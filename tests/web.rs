//! The web UI, driven the way a browser would.

mod common;

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;

use agent_broker::web::auth::Cost;
use agent_broker::web::{Req, Resp, Web, pairs, serve};
use common::*;
use serde_json::json;

const HOST: &str = "localhost:8443";
const PASSWORD: &str = "correct horse battery";
/// The unix account the person's browser reaches the socket from.
const HUMAN: u32 = 7000;

struct Site {
    w: World,
    web: Arc<Web>,
}

/// One browser: its cookie and where its session lives.
#[derive(Default, Clone)]
struct Browser {
    cookies: String,
    base: String,
}

impl Site {
    fn new() -> Site {
        let w = World::new();
        w.broker.db.conn().execute("UPDATE users SET is_admin = 1 WHERE username = 'alice'", []).unwrap();
        let web = Arc::new(Web::new(w.broker.clone(), Cost { memory_kib: 8, passes: 1 }));
        Site { w, web }
    }

    fn request(&self, method: &str, target: &str, cookies: &str, form: &[(&str, &str)]) -> Resp {
        self.request_as(HUMAN, method, target, cookies, form)
    }

    /// A request from the given unix account.
    fn request_as(
        &self,
        peer: u32,
        method: &str,
        target: &str,
        cookies: &str,
        form: &[(&str, &str)],
    ) -> Resp {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        self.web.handle(&Req {
            peer,
            method: method.into(),
            path: path.into(),
            query: pairs(query),
            host: HOST.into(),
            origin: (method == "POST").then(|| format!("http://{HOST}")),
            cookies: cookies.into(),
            form: form.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(),
        })
    }

    /// Gives the user a password through a one-time link, as `init` and admins do.
    fn set_password(&self, username: &str, password: &str) {
        let db = &self.w.broker.db;
        let user = db.user_id(username).unwrap().unwrap();
        let token = db.new_one_time_link(user, "setup").unwrap();
        let resp =
            self.request("POST", &format!("/setup/{token}"), "", &[("new", password), ("again", password)]);
        assert_eq!(resp.status, 303, "{}", resp.body);
    }

    fn login(&self, username: &str, password: &str) -> Browser {
        let resp = self.request("POST", "/login", "", &[("username", username), ("password", password)]);
        assert_eq!(resp.status, 303, "{}", resp.body);
        let cookie = resp.set_cookie.unwrap();
        assert!(cookie.contains("; HttpOnly") && cookie.contains("; SameSite=Strict"), "{cookie}");
        let base = resp.location.unwrap().strip_suffix("/repos").unwrap().to_string();
        Browser { cookies: cookie.split(';').next().unwrap().to_string(), base }
    }

    fn user(&self, username: &str) -> Browser {
        self.set_password(username, PASSWORD);
        self.login(username, PASSWORD)
    }

    fn get(&self, b: &Browser, page: &str) -> Resp {
        self.request("GET", &format!("{}/{page}", b.base), &b.cookies, &[])
    }

    /// The form token as the pages carry it.
    fn csrf(&self, b: &Browser) -> String {
        let body = self.get(b, "account").body;
        let at = body.find("name=\"_csrf\" value=\"").unwrap() + 20;
        body[at..at + 64].to_string()
    }

    fn post(&self, b: &Browser, action: &str, form: &[(&str, &str)]) -> Resp {
        let csrf = self.csrf(b);
        let mut form = form.to_vec();
        form.push(("_csrf", &csrf));
        self.request("POST", &format!("{}/{action}", b.base), &b.cookies, &form)
    }

    /// Posts and follows the redirect back to the page: its text, without the style sheet.
    fn done(&self, b: &Browser, action: &str, form: &[(&str, &str)]) -> String {
        let resp = self.post(b, action, form);
        assert_eq!(resp.status, 303, "{}", text(&resp.body));
        let to = resp.location.unwrap();
        text(&self.request("GET", &to, &b.cookies, &[]).body)
    }

    fn repo_id(&self, username: &str, name: &str) -> i64 {
        let db = &self.w.broker.db;
        let user = db.user_id(username).unwrap().unwrap();
        db.repo_rows(user).unwrap().iter().find(|r| r.full_name == name).unwrap().id
    }

    fn audit(&self) -> String {
        serde_json::to_string(&self.w.broker.db.audit_rows().unwrap()).unwrap()
    }
}

fn text(body: &str) -> String {
    match (body.find("<style>"), body.find("</style>")) {
        (Some(from), Some(to)) => format!("{}{}", &body[..from], &body[to + 8..]),
        _ => body.to_string(),
    }
}

#[test]
fn a_password_is_set_through_a_link_that_works_once() {
    let s = Site::new();
    let db = &s.w.broker.db;
    let alice = db.user_id("alice").unwrap().unwrap();
    let token = db.new_one_time_link(alice, "setup").unwrap();
    let link = format!("/setup/{token}");
    assert!(s.request("GET", &link, "", &[]).body.contains("Set the password of alice"));
    let differ = s.request("POST", &link, "", &[("new", PASSWORD), ("again", "something else!")]);
    assert!(differ.body.contains("the two entries differ"));
    let short = s.request("POST", &link, "", &[("new", "short"), ("again", "short")]);
    assert!(short.body.contains("at least 12 characters"));
    // Neither of these used the link up.
    let resp = s.request("POST", &link, "", &[("new", PASSWORD), ("again", PASSWORD)]);
    assert_eq!((resp.status, resp.location.as_deref()), (303, Some("/?ok=password")));
    assert_eq!(s.request("GET", &link, "", &[]).status, 404);
    assert_eq!(
        s.request("POST", &link, "", &[("new", "another password"), ("again", "another password")]).status,
        404
    );
    assert_eq!(s.request("GET", "/setup/nonsense", "", &[]).status, 404);
    // A newer link ends an older one.
    let old = db.new_one_time_link(alice, "reset").unwrap();
    db.new_one_time_link(alice, "reset").unwrap();
    assert_eq!(s.request("GET", &format!("/setup/{old}"), "", &[]).status, 404);
    // A link that is too old.
    let stale = db.new_one_time_link(alice, "reset").unwrap();
    db.conn().execute("UPDATE one_time_links SET expires = 1", []).unwrap();
    assert_eq!(s.request("GET", &format!("/setup/{stale}"), "", &[]).status, 404);
    let alice_browser = s.login("alice", PASSWORD);
    assert!(!s.audit().contains(PASSWORD));
    // Asking for a link ends the user's sessions at once, not only when the link is used.
    assert_eq!(s.get(&alice_browser, "repos").status, 200);
    db.new_one_time_link(alice, "reset").unwrap();
    assert_eq!(s.get(&alice_browser, "repos").status, 303);
}

#[test]
fn a_replacement_token_that_cannot_read_the_repo_switches_the_entry_off() {
    let s = Site::new();
    let alice = s.user("alice");
    let id = s.repo_id("alice", "o/a");
    let row = || s.w.broker.db.repo_row(s.w.broker.db.user_id("alice").unwrap().unwrap(), id).unwrap();
    assert!(s.w.ok("github_repos", json!({})).contains("o/a"));
    s.w.api.raw("GET /repos/o/a", 401, "", "{\"message\":\"Bad credentials\"}");
    let page = s.done(&alice, &format!("repos/{id}/token"), &[("token", "ghp_REVOKED")]);
    assert!(page.contains("could not read o/a") && page.contains("the entry is switched off"), "{page}");
    assert!(!page.contains("ghp_REVOKED"));
    assert!(!row().enabled && row().last_verified.is_none());
    assert!(!s.w.ok("github_repos", json!({})).contains("o/a"), "agents no longer see it");
    // A check that fails changes nothing; one that works says so, and its owner switches it on.
    assert!(s.done(&alice, &format!("repos/{id}/check"), &[]).contains("could not read o/a"));
    s.w.api.on("GET /repos/o/a", json!({"full_name": "o/a", "default_branch": "main"}));
    let page = s.done(&alice, &format!("repos/{id}/check"), &[]);
    assert!(page.contains("The token can read o/a. The entry is off; switch it on in its rules."), "{page}");
    assert!(!row().enabled && row().last_verified.is_some());
    s.done(&alice, &format!("repos/{id}/edit"), &[("prefix", "daniel/"), ("enabled", "1")]);
    assert!(s.w.ok("github_repos", json!({})).contains("o/a"));
    // All of it is in the audit log, with the unix account the browser came from.
    let rows = s.w.broker.db.audit_rows().unwrap();
    let seen: Vec<_> = rows
        .iter()
        .filter(|r| r["resource"] == "o/a" && r["uid"] == HUMAN)
        .map(|r| (r["event"].as_str().unwrap(), r["ok"].as_bool().unwrap(), r["detail"].as_str().unwrap()))
        .collect();
    assert_eq!(
        seen,
        [
            ("token replaced", false, "could not read the repo; entry switched off"),
            ("token checked", false, "could not read the repo"),
            ("token checked", true, "entry off"),
            ("repo rules changed", true, "prefix daniel/, enabled true, tools "),
        ]
    );
    // So is a change that was refused.
    s.done(&alice, &format!("repos/{id}/edit"), &[("prefix", "m")]);
    let rows = s.w.broker.db.audit_rows().unwrap();
    let refused = rows.iter().find(|r| r["event"] == "change refused").unwrap();
    assert!(refused["detail"].as_str().unwrap().contains("would cover the default branch main"));
}

#[test]
fn rules_are_held_against_what_is_stored_at_that_moment() {
    use agent_broker::web::store::{Checked, UserChange};
    let s = Site::new();
    let db = &s.w.broker.db;
    let alice = db.user_id("alice").unwrap().unwrap();
    let id = s.repo_id("alice", "o/a");
    // A check that finds the default branch under the prefix switches the entry off, and a
    // form filled in before that cannot switch it on again.
    let found = |default_branch: &str| agent_broker::github::Found {
        full_name: "o/a".into(),
        default_branch: default_branch.into(),
        parent: None,
    };
    assert!(matches!(
        db.set_repo_checked(alice, id, None, &found("daniel/main")).unwrap(),
        Checked::Covered(prefix, branch) if prefix == "daniel/" && branch == "daniel/main"
    ));
    assert!(db.update_repo(alice, id, "daniel/", &[], true).is_err());
    assert!(!db.repo_row(alice, id).unwrap().enabled);
    assert!(matches!(db.set_repo_checked(alice, id, None, &found("main")).unwrap(), Checked::Off));

    // Two admins cannot take each other away: the second change finds no admin left and
    // is undone as a whole.
    let bob = db.user_id("bob").unwrap().unwrap();
    db.change_user(bob, UserChange::Admin(true)).unwrap();
    db.change_user(alice, UserChange::Admin(false)).unwrap();
    for change in [UserChange::Admin(false), UserChange::Disable, UserChange::Delete] {
        assert!(db.change_user(bob, change).is_err());
    }
    let bob = db.user(bob).unwrap().unwrap();
    assert!(bob.is_admin && !bob.disabled);
    assert!(db.change_user(9999, UserChange::Enable).is_err(), "no such user");
}

#[test]
fn a_fresh_install_is_set_up_through_the_link_the_daemon_prints() {
    let s = Site::new();
    // A database whose users never got a password: nobody can log in, so there is a link, and
    // it can make one of those users the admin. What is theirs stays.
    let link = s.web.first_run_link().unwrap().unwrap();
    let form = [("username", "bob"), ("new", PASSWORD), ("again", PASSWORD)];
    let resp = s.request("POST", &link, "", &form);
    assert_eq!((resp.status, resp.location.as_deref()), (303, Some("/?ok=admin")));
    let bob = s.login("bob", PASSWORD);
    assert_eq!(s.get(&bob, "users").status, 200);
    assert!(s.get(&bob, "repos").body.contains("o/b"));
    // A new entry is offered with every tool but the one that takes pull requests out of draft.
    let page = s.get(&bob, "repos").body;
    assert!(page.contains("name=\"tool\" value=\"github_pr_ready\"> github_pr_ready"));
    assert!(page.contains("name=\"tool\" value=\"github_pr_retarget\"> github_pr_retarget"));
    assert!(page.contains("name=\"tool\" value=\"github_pr_create\" checked>"));
    // With an admin who can log in there is no such link, and the old one is over.
    assert_eq!(s.web.first_run_link().unwrap(), None);
    assert_eq!(s.request("POST", &link, "", &form).status, 404);
    // The login page only shows notices of its own.
    assert!(s.request("GET", "/?ok=admin", "", &[]).body.contains("You are the first admin."));
    assert!(!s.request("GET", "/?ok=Call%20this%20number", "", &[]).body.contains("Call this number"));
    s.w.broker.db.conn().execute("DELETE FROM users", []).unwrap();
    let old = s.web.first_run_link().unwrap().unwrap();
    let link = s.web.first_run_link().unwrap().unwrap();
    // Only the newest link works; a guess does not.
    assert_eq!(s.request("GET", &old, "", &[]).status, 404);
    assert_eq!(s.request("GET", "/setup/", "", &[]).status, 404);
    let page = s.request("GET", &link, "", &[]).body;
    assert!(page.contains("Nobody can log in as an admin yet") && page.contains("name=\"username\""));
    let create = |name: &str, new: &str, again: &str| {
        s.request("POST", &link, "", &[("username", name), ("new", new), ("again", again)])
    };
    assert!(create("Not A Name", PASSWORD, PASSWORD).body.contains("A username starts with"));
    assert!(create("dana", PASSWORD, "something else").body.contains("the two entries differ"));
    assert!(create("dana", "short", "short").body.contains("at least 12 characters"));
    assert!(create("dana", "short", "short").body.contains("name=\"username\" value=\"dana\""));
    assert!(s.w.broker.db.users().unwrap().is_empty(), "nothing was created by those");
    assert_eq!(create("dana", PASSWORD, PASSWORD).status, 303);
    // She is an admin and can log in; the link is used up, also for a second admin.
    let dana = s.login("dana", PASSWORD);
    assert_eq!(s.get(&dana, "users").status, 200);
    assert_eq!(s.request("GET", &link, "", &[]).status, 404);
    assert_eq!(create("eve", PASSWORD, PASSWORD).status, 404);
    assert_eq!(s.w.broker.db.users().unwrap().len(), 1);
    assert_eq!(s.web.first_run_link().unwrap(), None);
    let audit = s.audit();
    assert!(
        audit.contains("first admin created") && !audit.contains(&link[7..]) && !audit.contains(PASSWORD)
    );
}

#[test]
fn login_takes_the_right_password_and_slows_guessing() {
    let s = Site::new();
    s.set_password("alice", PASSWORD);
    let attempt = |name: &str, password: &str| {
        s.request("POST", "/login", "", &[("username", name), ("password", password)])
    };
    // The same answer for a wrong password, an unknown user and a user without a password.
    for (name, password) in [("alice", "wrong password!"), ("nobody", PASSWORD), ("bob", PASSWORD)] {
        let resp = attempt(name, password);
        assert_eq!(resp.status, 401);
        assert!(resp.body.contains("Wrong username or password.") && resp.set_cookie.is_none(), "{name}");
    }
    // After a failure the name has to wait, even with the right password.
    let resp = attempt("alice", PASSWORD);
    assert!(resp.status == 401 && resp.body.contains("Too many attempts"), "{}", resp.body);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    // Another unix account, an agent's for one, cannot keep her out by failing for her.
    let form = [("username", "alice"), ("password", "a wrong guess!")];
    for _ in 0..8 {
        assert_eq!(s.request_as(STRANGER, "POST", "/login", "", &form).status, 401);
    }
    assert_eq!(attempt("alice", PASSWORD).status, 303);
    // A name too long to be one is turned down without being kept.
    assert_eq!(attempt(&"x".repeat(70_000), PASSWORD).status, 401);
    // A disabled user cannot log in.
    s.w.broker.db.conn().execute("UPDATE users SET disabled = 1 WHERE username = 'alice'", []).unwrap();
    assert_eq!(attempt("alice", PASSWORD).status, 401);
    let audit = s.audit();
    assert!(audit.contains("\"detail\":\"as nobody\"") && !audit.contains(PASSWORD), "{audit}");
}

#[test]
fn a_page_needs_the_cookie_and_the_secret_in_the_path() {
    let s = Site::new();
    let alice = s.user("alice");
    let bob = s.user("bob");
    assert_eq!(s.get(&alice, "repos").status, 200);
    let login = |resp: Resp| (resp.status, resp.location) == (303, Some("/".to_string()));
    // The cookie alone, as another server on localhost would get it.
    let other_path = Browser { base: "/s/0000".into(), ..alice.clone() };
    assert!(login(s.get(&other_path, "repos")));
    // The path alone, and the path with someone else's cookie.
    assert!(login(s.get(&Browser { cookies: String::new(), ..alice.clone() }, "repos")));
    assert!(login(s.get(&Browser { cookies: bob.cookies.clone(), ..alice.clone() }, "repos")));
    let csrf = s.csrf(&alice);
    let path = format!("{}/logout", alice.base);
    assert!(login(s.request("POST", &path, &bob.cookies, &[("_csrf", &csrf)])));
    assert_eq!(s.get(&alice, "repos").status, 200);
    // Sessions run out when idle, and at the latest after half a day.
    let db = &s.w.broker.db;
    db.conn().execute("UPDATE sessions SET last_seen = last_seen - 1801", []).unwrap();
    assert!(login(s.get(&alice, "repos")));
    let alice = s.login("alice", PASSWORD);
    db.conn().execute("UPDATE sessions SET created = created - 43201", []).unwrap();
    assert!(login(s.get(&alice, "repos")));
    // Logging out ends the session for good.
    let alice = s.login("alice", PASSWORD);
    let resp = s.post(&alice, "logout", &[]);
    assert!(resp.set_cookie.as_deref().unwrap().contains("Max-Age=0"));
    assert!(login(s.get(&alice, "repos")));
    // The database holds no session id or secret as such.
    let alice = s.login("alice", PASSWORD);
    let id = alice.cookies.split('=').nth(1).unwrap();
    let stored: i64 = db
        .conn()
        .query_row(
            "SELECT count(*) FROM sessions WHERE id_hash = ?1 OR secret_hash = ?2",
            [id, &alice.base[3..]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored, 0);
}

#[test]
fn a_change_needs_our_origin_our_host_and_the_form_token() {
    let s = Site::new();
    let alice = s.user("alice");
    let csrf = s.csrf(&alice);
    let id = s.repo_id("alice", "o/a").to_string();
    let path = format!("{}/repos/{id}/delete", alice.base);
    let req = |origin: Option<&str>, host: &str, token: &str| Req {
        method: "POST".into(),
        path: path.clone(),
        host: host.into(),
        origin: origin.map(Into::into),
        cookies: alice.cookies.clone(),
        form: vec![("_csrf".to_string(), token.to_string())],
        ..Default::default()
    };
    let ours = format!("http://{HOST}");
    // Another port on localhost is another origin, and gets the cookie all the same.
    for (origin, host, token, status) in [
        (None, HOST, csrf.as_str(), 403),
        (Some("http://localhost:9999"), HOST, &csrf, 403),
        (Some("https://localhost:8443"), HOST, &csrf, 403),
        (Some("null"), HOST, &csrf, 403),
        (Some(ours.as_str()), "evil.example", &csrf, 400),
        (Some("http://localhost:"), "localhost:", &csrf, 400),
        (Some("http://evil.example"), "evil.example", &csrf, 400),
        (Some(&ours), HOST, "", 403),
        (Some(&ours), HOST, &"0".repeat(64), 403),
    ] {
        assert_eq!(s.web.handle(&req(origin, host, token)).status, status, "{origin:?} {host} {token}");
    }
    s.repo_id("alice", "o/a");
    for method in ["PUT", "DELETE", "HEAD"] {
        let mut other = req(Some(&ours), HOST, &csrf);
        other.method = method.into();
        assert_eq!(s.web.handle(&other).status, 405);
    }
    // And with everything in place it goes through.
    assert_eq!(s.web.handle(&req(Some(&ours), HOST, &csrf)).status, 303);
    assert!(s.w.broker.db.repo_rows(s.w.broker.db.user_id("alice").unwrap().unwrap()).unwrap().is_empty());
}

#[test]
fn repos_are_set_up_in_the_browser_and_tokens_never_come_back() {
    let s = Site::new();
    let alice = s.user("alice");
    let token = "github_pat_NEWTOKEN123";
    let form = |repo: &'static str, token: &'static str, prefix: &'static str| {
        vec![("repo", repo), ("token", token), ("prefix", prefix), ("tool", "github_push")]
    };
    let mut made_up = form("o/new", token, "al/");
    made_up.push(("tool", "made_up"));
    assert!(s.done(&alice, "repos/add", &made_up).contains("There is no tool made_up."));
    // Nothing is stored for a token that cannot be one, or for rules that make no sense.
    assert!(
        s.done(&alice, "repos/add", &form("o/new", "not a token!", "al/"))
            .contains("does not look like a GitHub token")
    );
    assert!(s.done(&alice, "repos/add", &form("o/new/x", token, "al/")).contains("class=\"err\""));
    assert!(s.done(&alice, "repos/add", &form("o/new", token, "")).contains("class=\"err\""));
    s.w.api.on("GET /repos/o/new", json!({"full_name": "O/New", "default_branch": "main"}));
    assert!(
        s.done(&alice, "repos/add", &form("o/new", token, "ma"))
            .contains("would cover the default branch main")
    );
    assert_eq!(s.w.broker.db.repo_rows(s.w.broker.db.user_id("alice").unwrap().unwrap()).unwrap().len(), 1);

    // Added under the name GitHub gives it, with the tools that exist.
    let page = s.done(&alice, "repos/add", &form("o/new", token, "al/"));
    assert!(page.contains("Added O/New. The token can read it; its default branch is main."), "{page}");
    assert!(s.w.api.seen.lock().unwrap().last().unwrap().headers.contains("bearer github_pat_newtoken123"));
    let id = s.repo_id("alice", "O/New");
    let row = s.w.broker.db.repo_row(s.w.broker.db.user_id("alice").unwrap().unwrap(), id).unwrap();
    assert_eq!(
        (row.branch_prefix.as_str(), row.tools, row.enabled),
        ("al/", vec!["github_push".to_string()], true)
    );
    // The agent sees it at once.
    assert!(s.w.ok("github_repos", json!({})).contains("O/New: branch prefix al/"));
    assert!(s.done(&alice, "repos/add", &form("o/new", token, "al/")).contains("already configured"));

    // Changing the rules.
    let edit = format!("repos/{id}/edit");
    let page = s.done(&alice, &edit, &[("prefix", "alice/"), ("tool", "github_fetch"), ("enabled", "1")]);
    assert!(page.contains("Saved the rules for O/New."));
    assert!(
        s.w.ok("github_repos", json!({}))
            .contains("O/New: branch prefix alice/, default branch main, tools: github_fetch")
    );
    assert!(
        s.done(&alice, &edit, &[("prefix", "m"), ("enabled", "1")])
            .contains("would cover the default branch")
    );
    s.done(&alice, &edit, &[("prefix", "alice/")]);
    assert!(!s.w.ok("github_repos", json!({})).contains("O/New"), "switched off");

    // A new token is checked, and a bad one is refused without touching the old one.
    let replace = format!("repos/{id}/token");
    assert!(
        s.done(&alice, &replace, &[("token", "bad token")]).contains("does not look like a GitHub token")
    );
    s.w.api.on("GET /repos/O/New", json!({"full_name": "O/Renamed", "default_branch": "trunk"}));
    let page = s.done(&alice, &replace, &[("token", "ghp_SECOND456")]);
    assert!(page.contains("The token can read O/Renamed."), "{page}");
    assert!(page.contains("<code>trunk</code>"));

    // No page and no log gives a token back.
    let mut seen = s.audit();
    for page in ["repos", "accounts", "audit", "audit/all", "account", "users"] {
        seen.push_str(&s.get(&alice, page).body);
    }
    for secret in [token, "ghp_SECOND456", TOKEN, "bobToken"] {
        assert!(!seen.contains(secret), "{secret}");
    }

    // A check stores what GitHub says now, and that can switch the entry off: here the
    // default branch moved under the prefix.
    s.done(&alice, &edit, &[("prefix", "alice/"), ("tool", "github_push"), ("enabled", "1")]);
    s.w.api.on("GET /repos/O/Renamed", json!({"full_name": "O/Renamed", "default_branch": "alice/main"}));
    let page = s.done(&alice, &format!("repos/{id}/check"), &[]);
    assert!(page.contains("would cover the default branch alice/main. The entry is switched off"), "{page}");
    assert!(page.contains("<code>alice/main</code>"));
    assert!(!s.w.ok("github_repos", json!({})).contains("O/Renamed"));
    assert!(s.done(&alice, &edit, &[("prefix", "alice/"), ("enabled", "1")]).contains("would cover"));
    // A rename on GitHub must not leave two entries for one repo.
    s.w.api.on("GET /repos/O/Renamed", json!({"full_name": "o/a", "default_branch": "main"}));
    let page = s.done(&alice, &format!("repos/{id}/check"), &[]);
    assert!(page.contains("GitHub calls this repo o/a now, and there is another entry for that."), "{page}");
    assert_eq!(s.repo_id("alice", "O/Renamed"), id);
    // The entry was filed under the name GitHub gave, not the one typed.
    let rows = s.w.broker.db.audit_rows().unwrap();
    let added: Vec<_> =
        rows.iter().filter(|r| r["event"] == "repo added").map(|r| r["resource"].clone()).collect();
    assert_eq!(added, [json!("O/New")]);

    // Deleting removes the entry, the token and the mirror.
    let mirror = s.w.dir.path().join(format!("data/mirrors/{id}.git"));
    std::fs::create_dir_all(&mirror).unwrap();
    assert!(s.done(&alice, &format!("repos/{id}/delete"), &[]).contains("Deleted the entry for O/Renamed"));
    assert!(!mirror.exists());
    let left: i64 =
        s.w.broker.db.conn().query_row("SELECT count(*) FROM credentials", [], |r| r.get(0)).unwrap();
    assert_eq!(left, 2, "alice's first repo and bob's");
}

#[test]
fn a_fork_sends_its_pull_requests_to_the_repo_it_was_forked_from() {
    let s = Site::new();
    let alice = s.user("alice");
    let form = |repo: &'static str, prefix: &'static str| {
        vec![
            ("repo", repo),
            ("token", "ghp_CLASSIC789"),
            ("prefix", prefix),
            ("tool", "github_push"),
            ("to_upstream", "1"),
        ]
    };
    // Which repo that is, only GitHub says. Without its word nothing is stored.
    s.w.api.on("GET /repos/alice/plain", json!({"full_name": "alice/plain", "default_branch": "main"}));
    assert!(
        s.done(&alice, "repos/add", &form("alice/plain", "al/"))
            .contains("does not say that alice/plain is a fork")
    );
    assert!(
        s.done(&alice, "repos/add", &form("alice/unread", "al/"))
            .contains("is not known. Nothing was stored.")
    );
    let fork = |parent: serde_json::Value| json!({"full_name": "alice/proofs", "default_branch": "main", "fork": true, "parent": parent});
    s.w.api.on(
        "GET /repos/alice/proofs",
        fork(json!({"id": 40, "full_name": "goat/proofs", "default_branch": "trunk"})),
    );
    // The prefix must spare the default branch of both.
    assert!(
        s.done(&alice, "repos/add", &form("alice/proofs", "tr"))
            .contains("would cover the default branch trunk")
    );
    let page = s.done(&alice, "repos/add", &form("alice/proofs", "al/"));
    assert!(
        page.contains("Added alice/proofs.") && page.contains("Pull requests go to goat/proofs."),
        "{page}"
    );
    assert!(page.contains(
        "A fork: pull requests go to <code>goat/proofs</code>, default branch <code>trunk</code>."
    ));
    let listed = s.w.ok("github_repos", json!({}));
    assert!(listed.contains("alice/proofs: branch prefix al/, default branch main, a fork: pull requests go to goat/proofs (default branch trunk)"), "{listed}");
    let id = s.repo_id("alice", "alice/proofs");
    assert!(
        s.done(&alice, &format!("repos/{id}/edit"), &[("prefix", "tru"), ("enabled", "1")])
            .contains("would cover the default branch trunk")
    );
    // A check follows the other repo's rename and its default branch.
    s.w.api.on(
        "GET /repos/alice/proofs",
        fork(json!({"id": 40, "full_name": "goat/theorems", "default_branch": "al/next"})),
    );
    let page = s.done(&alice, &format!("repos/{id}/check"), &[]);
    assert!(page.contains("would cover the default branch al/next. The entry is switched off"), "{page}");
    assert!(page.contains("<code>goat/theorems</code>"));
    // A name that could not go into a URL is not taken from GitHub's answer either.
    s.w.api.on(
        "GET /repos/alice/proofs",
        fork(json!({"id": 40, "full_name": "goat/../x", "default_branch": "trunk"})),
    );
    let page = s.done(&alice, &format!("repos/{id}/check"), &[]);
    assert!(page.contains("no longer says that alice/proofs is a fork"), "{page}");
    assert!(!s.w.ok("github_repos", json!({})).contains("alice/proofs"));
    // Switched off like that, it cannot be switched on by hand: not until a check finds the
    // same repo again.
    let on = [("prefix", "al/"), ("enabled", "1")];
    assert!(s.done(&alice, &format!("repos/{id}/edit"), &on).contains("This entry stays off"));
    s.w.api.on(
        "GET /repos/alice/proofs",
        fork(json!({"id": 40, "full_name": "goat/theorems", "default_branch": "trunk"})),
    );
    s.done(&alice, &format!("repos/{id}/check"), &[]);
    assert!(s.done(&alice, &format!("repos/{id}/edit"), &on).contains("Saved the rules"));
    assert!(s.w.ok("github_repos", json!({})).contains("pull requests go to goat/theorems"));
    // Another repo that GitHub gives as the origin later is not the one this was added with.
    s.w.api.on(
        "GET /repos/alice/proofs",
        fork(json!({"id": 41, "full_name": "stranger/proofs", "default_branch": "trunk"})),
    );
    let page = s.done(&alice, &format!("repos/{id}/check"), &[]);
    assert!(page.contains("GitHub now gives another repo, stranger/proofs"), "{page}");
    assert!(page.contains("<code>goat/theorems</code>"), "{page}");
    assert!(!s.w.ok("github_repos", json!({})).contains("proofs"));
    assert!(s.done(&alice, &format!("repos/{id}/edit"), &on).contains("This entry stays off"));
    // An entry that was not added as a fork stays what it is, whatever GitHub says later.
    let own = s.repo_id("alice", "o/a");
    s.w.api.on(
        "GET /repos/o/a",
        json!({"full_name": "o/a", "default_branch": "main", "fork": true,
        "parent": {"id": 50, "full_name": "goat/a", "default_branch": "main"}}),
    );
    s.done(&alice, &format!("repos/{own}/check"), &[]);
    let listed = s.w.ok("github_repos", json!({}));
    assert!(listed.contains("o/a") && !listed.contains("goat/a"), "{listed}");
}

#[test]
fn a_token_that_cannot_read_the_repo_yet_is_kept_but_off() {
    let s = Site::new();
    let alice = s.user("alice");
    s.w.api.raw("GET /repos/org/wait", 404, "", "{\"message\":\"Not Found ECHO\"}");
    let form =
        [("repo", "org/wait"), ("token", "github_pat_WAITING"), ("prefix", "al/"), ("tool", "github_push")];
    let page = s.done(&alice, "repos/add", &form);
    assert!(page.contains("Saved org/wait, but switched off"), "{page}");
    assert!(page.contains("HTTP 404") && !page.to_lowercase().contains("github_pat_waiting"), "{page}");
    assert!(!s.w.ok("github_repos", json!({})).contains("org/wait"));
    let id = s.repo_id("alice", "org/wait");
    // It cannot be switched on by hand, only by a check that works.
    let page = s.done(&alice, &format!("repos/{id}/edit"), &[("prefix", "al/"), ("enabled", "1")]);
    assert!(page.contains("stays off until"));
    assert!(s.done(&alice, &format!("repos/{id}/check"), &[]).contains("could not read org/wait"));
    s.w.api.on("GET /repos/org/wait", json!({"full_name": "org/wait", "default_branch": "main"}));
    assert!(s.done(&alice, &format!("repos/{id}/check"), &[]).contains("The entry is now on."));
    assert!(s.w.ok("github_repos", json!({})).contains("org/wait"));
}

#[test]
fn sensitive_changes_ask_for_the_password_again() {
    let s = Site::new();
    let alice = s.user("alice");
    let id = s.repo_id("alice", "o/a");
    let edit = format!("repos/{id}/edit");
    let form = [("prefix", "new/"), ("tool", "github_push"), ("enabled", "1")];
    let prefix = || {
        s.w.broker.db.repo_row(s.w.broker.db.user_id("alice").unwrap().unwrap(), id).unwrap().branch_prefix
    };
    s.w.broker.db.conn().execute("UPDATE sessions SET last_password = last_password - 301", []).unwrap();
    // The change waits, and the page carries what was submitted.
    let ask = s.post(&alice, &edit, &form);
    assert_eq!(ask.status, 200);
    assert!(ask.body.contains("Confirm with your password"));
    assert!(
        ask.body.contains("name=\"prefix\" value=\"new/\"")
            && ask.body.contains("name=\"tool\" value=\"github_push\"")
    );
    assert_eq!(prefix(), "daniel/");
    let mut with = form.to_vec();
    with.push(("_password", "not the password"));
    let wrong = s.post(&alice, &edit, &with);
    assert!(wrong.status == 200 && wrong.body.contains("That was not the password."));
    assert_eq!(prefix(), "daniel/");
    std::thread::sleep(std::time::Duration::from_millis(1100));
    with.pop();
    with.push(("_password", PASSWORD));
    assert_eq!(s.post(&alice, &edit, &with).status, 303);
    assert_eq!(prefix(), "new/");
    // For a while after that, no question.
    assert_eq!(s.post(&alice, &edit, &[("prefix", "newer/"), ("enabled", "1")]).status, 303);
    assert_eq!(prefix(), "newer/");
    // Reading and getting a link code are not sensitive.
    s.w.broker.db.conn().execute("UPDATE sessions SET last_password = last_password - 301", []).unwrap();
    assert_eq!(s.get(&alice, "repos").status, 200);
    assert!(s.post(&alice, "accounts/code", &[]).body.contains("Link code:"));
    let check = format!("repos/{id}/check");
    for action in [
        "repos/add",
        check.as_str(),
        "accounts/5001/unlink",
        "accounts/5001/limits",
        "accounts/5001/confirm",
        "users/add",
    ] {
        assert!(s.post(&alice, action, &[]).body.contains("Confirm with your password"), "{action}");
    }
    // The page that asks is built from the request's path, which is not trusted.
    let ask = s.post(&alice, "repos/1/x\"><b>y", &[]).body;
    assert!(ask.contains("Confirm with your password") && !ask.contains("x\"><b>y"), "{}", text(&ask));
    // A token that was typed is asked for again, not sent back in the page.
    let ask =
        s.post(&alice, "repos/add", &[("repo", "o/new"), ("token", "ghp_TYPED"), ("prefix", "al/")]).body;
    assert!(ask.contains("name=\"repo\" value=\"o/new\"") && ask.contains("The token, once more"));
    assert!(!ask.contains("ghp_TYPED"));
}

#[test]
fn the_password_is_changed_with_the_old_one() {
    let s = Site::new();
    let alice = s.user("alice");
    let elsewhere = s.login("alice", PASSWORD);
    let new = "a much better password";
    let change = |old: &str, new: &str, again: &str| {
        s.post(&alice, "account/password", &[("_password", old), ("new", new), ("again", again)])
    };
    // A wrong current password goes back to the form. No page carries the new one.
    let wrong = change("not the password", new, new);
    assert_eq!(wrong.status, 303);
    let page = s.request("GET", &wrong.location.unwrap(), &alice.cookies, &[]).body;
    assert!(page.contains("That was not the password.") && !page.contains(new));
    // While she has to wait, the right password is not called wrong, and the wait does not grow.
    let page = s.done(&alice, "account/password", &[("_password", PASSWORD), ("new", new), ("again", new)]);
    assert!(page.contains("Too many attempts. Try again in 1 seconds."), "{page}");
    let id = s.repo_id("alice", "o/a");
    s.w.broker.db.conn().execute("UPDATE sessions SET last_password = last_password - 301", []).unwrap();
    let ask = s.post(&alice, &format!("repos/{id}/delete"), &[("_password", PASSWORD)]).body;
    assert!(ask.contains("Too many attempts") && !ask.contains("That was not the password."));
    assert_eq!(s.audit().matches("password check").count(), 1);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let page =
        s.done(&alice, "account/password", &[("_password", PASSWORD), ("new", new), ("again", "other")]);
    assert!(page.contains("The two entries differ."));
    let page =
        s.done(&alice, "account/password", &[("_password", PASSWORD), ("new", "short"), ("again", "short")]);
    assert!(page.contains("at least 12 characters"));
    assert_eq!(change(PASSWORD, new, new).status, 303);
    // This session goes on, the other one is over, and only the new password logs in.
    assert_eq!(s.get(&alice, "account").status, 200);
    assert_eq!(s.get(&elsewhere, "account").status, 303);
    assert_eq!(s.request("POST", "/login", "", &[("username", "alice"), ("password", PASSWORD)]).status, 401);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    s.login("alice", new);
    assert!(!s.audit().contains(new));
}

#[test]
fn a_unix_account_is_linked_by_a_code_and_a_confirmation() {
    let s = Site::new();
    let alice = s.user("alice");
    let page = s.post(&alice, "accounts/code", &[]).body;
    let at = page.find("Link code: <code>").unwrap() + 17;
    let code = &page[at..at + 10];
    // The account presents the code over the agent socket.
    s.w.become_uid(STRANGER);
    let mut raw = Raw::connect(&s.w);
    raw.send("link", json!({"code": code}), None);
    assert!(s.w.err("github_repos", json!({})).contains("not linked"), "a claim alone links nothing");
    let page = s.get(&alice, "accounts").body;
    assert!(page.contains(&format!("<code>agent{STRANGER}</code> (uid {STRANGER}) wants to link")), "{page}");
    // Someone else cannot confirm it.
    let bob = s.user("bob");
    assert!(s.done(&bob, &format!("accounts/{STRANGER}/confirm"), &[]).contains("no unexpired claim"));
    assert!(s.done(&alice, &format!("accounts/{STRANGER}/confirm"), &[]).contains("Linked the unix account"));
    assert!(s.w.ok("github_repos", json!({})).contains("o/a"));

    // Limiting it to some repos; a repo of someone else in the form changes nothing.
    let theirs = s.repo_id("bob", "o/b").to_string();
    let limits = format!("accounts/{STRANGER}/limits");
    s.done(&alice, &limits, &[("repo", &theirs)]);
    assert!(s.w.err("github_pr_list", json!({})).contains("no repos are available"));
    let mine = s.repo_id("alice", "o/a").to_string();
    s.done(&alice, &limits, &[("repo", &mine), ("repo", &theirs)]);
    assert!(s.w.ok("github_repos", json!({})).starts_with("o/a:"));
    assert!(s.done(&bob, &limits, &[("all", "1")]).contains("no such linked account"));

    assert!(s.done(&bob, &format!("accounts/{STRANGER}/unlink"), &[]).contains("no such linked account"));
    assert!(s.done(&alice, &format!("accounts/{STRANGER}/unlink"), &[]).contains("Unlinked uid"));
    assert!(s.w.err("github_repos", json!({})).contains("not linked"));
}

#[test]
fn users_only_reach_what_is_theirs() {
    let s = Site::new();
    let alice = s.user("alice");
    let bob = s.user("bob");
    // Bob is no admin.
    for page in ["users", "audit/all"] {
        assert_eq!(s.get(&bob, page).status, 404);
    }
    for action in ["users/add", "users/1/delete", "users/1/reset", "users/2/admin"] {
        assert_eq!(s.post(&bob, action, &[("username", "eve")]).status, 404, "{action}");
    }
    // Nobody acts on another user's repo, admin or not.
    let (hers, his) = (s.repo_id("alice", "o/a"), s.repo_id("bob", "o/b"));
    for (who, id) in [(&alice, his), (&bob, hers)] {
        for action in ["edit", "token", "delete", "check"] {
            let form = [("prefix", "x/"), ("token", "ghp_X")];
            let page = s.done(who, &format!("repos/{id}/{action}"), &form);
            assert!(page.contains("no such repo entry"), "{action}: {page}");
        }
    }
    assert!(!s.get(&alice, "repos").body.contains("o/b") && !s.get(&bob, "repos").body.contains("o/a"));
    // Each sees their own audit entries; the admin can see all.
    s.w.ok("github_repos", json!({}));
    s.w.broker
        .db
        .conn()
        .execute("UPDATE audit SET detail = '<script>x</script>' WHERE event = 'start'", [])
        .unwrap();
    let own = s.get(&alice, "audit").body;
    assert!(
        own.contains("github_repos")
            && own.contains("&lt;script&gt;x&lt;/script&gt;")
            && !own.contains("<script>")
    );
    assert!(!s.get(&bob, "audit").body.contains("github_repos"));
    assert!(s.get(&alice, "audit/all").body.contains("bob"));
    assert!(!s.get(&alice, "audit?tool=github_push").body.contains("github_repos"));
    assert!(s.get(&alice, "audit?tool=github_repos").body.contains("alice (uid 5001)"));
}

#[test]
fn admins_manage_users_but_one_admin_always_remains() {
    let s = Site::new();
    let alice = s.user("alice");
    let db = &s.w.broker.db;
    assert!(s.done(&alice, "users/add", &[("username", "Bad Name")]).contains("A username starts with"));
    assert!(s.done(&alice, "users/add", &[("username", "bob")]).contains("There is a user bob already."));
    // A new user gets a link, sets a password and is in.
    let page = s.post(&alice, "users/add", &[("username", "carol")]).body;
    let at = page.find("http://localhost:8443/setup/").unwrap();
    let link = &page[at + 21..at + 28 + 52];
    assert_eq!(s.request("POST", link, "", &[("new", PASSWORD), ("again", PASSWORD)]).status, 303);
    let carol = s.login("carol", PASSWORD);
    assert_eq!(s.get(&carol, "users").status, 404);
    let id = |name: &str| db.user_id(name).unwrap().unwrap();
    // The only admin cannot be taken away, by herself or through anyone.
    let own = id("alice");
    for action in ["disable", "delete", "unadmin"] {
        assert!(
            s.done(&alice, &format!("users/{own}/{action}"), &[]).contains("cannot be done to your own user")
        );
    }
    s.done(&alice, &format!("users/{}/admin", id("carol")), &[]);
    let carol = s.login("carol", PASSWORD);
    assert_eq!(s.get(&carol, "users").status, 200);
    db.conn().execute("UPDATE users SET disabled = 1 WHERE username = 'carol'", []).unwrap();
    db.conn().execute("UPDATE users SET disabled = 0 WHERE username = 'carol'", []).unwrap();
    s.done(&carol, &format!("users/{own}/unadmin"), &[]);
    assert_eq!(s.get(&alice, "users").status, 404);
    let me = id("carol");
    assert!(s.done(&carol, &format!("users/{me}/unadmin"), &[]).contains("cannot be done to your own user"));
    db.conn().execute("UPDATE users SET is_admin = 1 WHERE username = 'alice'", []).unwrap();
    db.conn().execute("UPDATE users SET disabled = 1 WHERE username = 'carol'", []).unwrap();
    assert_eq!(s.get(&carol, "users").status, 303, "a disabled user's session is over");
    db.conn().execute("UPDATE users SET disabled = 0 WHERE username = 'carol'", []).unwrap();

    // Disabling stops the user's agents at once, and ends their sessions.
    s.set_password("bob", PASSWORD);
    let bob = s.login("bob", PASSWORD);
    s.w.become_uid(BOB);
    assert!(s.w.ok("github_repos", json!({})).contains("o/b"));
    assert!(s.done(&alice, &format!("users/{}/disable", id("bob")), &[]).contains("Disabled bob."));
    assert!(s.w.err("github_repos", json!({})).contains("not linked"));
    assert_eq!(s.get(&bob, "repos").status, 303);
    s.done(&alice, &format!("users/{}/enable", id("bob")), &[]);
    assert!(s.w.ok("github_repos", json!({})).contains("o/b"));
    // A reset link lets the admin hand the account back, without learning the password.
    let page = s.post(&alice, &format!("users/{}/reset", id("bob")), &[]).body;
    assert!(page.contains("One-time link for bob"));
    let rows = db.audit_rows().unwrap();
    let made = rows.iter().find(|r| r["event"] == "reset link made").unwrap();
    assert_eq!((made["username"].as_str(), made["detail"].as_str()), (Some("bob"), Some("by alice")));
    // Deleting takes the user's tokens, repos, links and mirrors along.
    let repo = s.repo_id("bob", "o/b");
    let mirror = s.w.dir.path().join(format!("data/mirrors/{repo}.git"));
    std::fs::create_dir_all(&mirror).unwrap();
    assert!(s.done(&alice, &format!("users/{}/delete", id("bob")), &[]).contains("Deleted bob"));
    assert!(s.w.err("github_repos", json!({})).contains("not linked"));
    assert!(!mirror.exists());
    let left: i64 = db
        .conn()
        .query_row(
            "SELECT (SELECT count(*) FROM credentials WHERE token = 'bobToken')
                  + (SELECT count(*) FROM linked_accounts WHERE uid = ?1)",
            [BOB],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(left, 0);
    // Someone who later gets the same name does not find the old user's entries.
    assert!(s.audit().contains("\"username\":\"bob (deleted)\""));
    let page = s.post(&alice, "users/add", &[("username", "bob")]).body;
    let at = page.find("http://localhost:8443/setup/").unwrap();
    let link = &page[at + 21..at + 28 + 52];
    assert_eq!(s.request("POST", link, "", &[("new", PASSWORD), ("again", PASSWORD)]).status, 303);
    let bob = s.login("bob", PASSWORD);
    let log = s.get(&bob, "audit").body;
    assert!(!log.contains("github_repos") && log.contains("login ok"), "{}", text(&log));
    let audit = s.audit();
    for event in ["user created", "user admin", "user disable", "user delete", "reset link made"] {
        assert!(audit.contains(&format!("\"event\":\"{event}\"")), "{event}");
    }
}

#[test]
fn over_the_socket_pages_come_with_strict_headers() {
    let s = Site::new();
    let path = s.w.dir.path().join("run/admin.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let web = s.web.clone();
    std::thread::spawn(move || serve(web, listener));
    let exchange = |request: &str| {
        let mut stream = UnixStream::connect(&path).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).unwrap();
        reply
    };
    let reply = exchange("GET / HTTP/1.1\r\nHost: localhost:8443\r\nConnection: close\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let lower = reply.to_lowercase();
    for header in [
        "cache-control: no-store",
        // Not "no-referrer": with that, browsers send forms with the origin "null".
        "referrer-policy: same-origin",
        "x-content-type-options: nosniff",
        "content-security-policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        "content-type: text/html; charset=utf-8",
    ] {
        assert!(lower.contains(header), "{header}\n{reply}");
    }
    assert!(reply.contains("name=\"password\"") && !lower.contains("<script"));
    // A whole login, as bytes on the socket.
    s.set_password("alice", PASSWORD);
    let form = format!("username=alice&password={}", PASSWORD.replace(' ', "+"));
    let reply = exchange(&format!(
        "POST /login HTTP/1.1\r\nHost: localhost:8443\r\nOrigin: http://localhost:8443\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
        form.len()
    ));
    assert!(reply.starts_with("HTTP/1.1 303"), "{reply}");
    let lower = reply.to_lowercase();
    assert!(lower.contains("set-cookie: ab_session=") && lower.contains("location: /s/"), "{reply}");
    assert!(
        exchange("GET / HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n")
            .starts_with("HTTP/1.1 400")
    );
    // What could be read in two ways is not read at all.
    for bad in [
        "GET / HTTP/1.1\r\nHost: localhost\r\nHost: localhost\r\n\r\n",
        "POST /login HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nxx",
        "GET http://localhost/ HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET / HTTP/2\r\nHost: localhost\r\n\r\n",
        "GET /\r\n\r\n",
    ] {
        assert!(exchange(bad).starts_with("HTTP/1.1 400"), "{bad}");
    }
    let huge = "x".repeat(70_000);
    let reply = exchange(&format!(
        "POST /login HTTP/1.1\r\nHost: localhost:8443\r\nOrigin: http://localhost:8443\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{huge}",
        huge.len()
    ));
    assert!(reply.starts_with("HTTP/1.1 400"), "{}", &reply[..40]);
}
