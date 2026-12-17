# agent-broker

Lets AI coding agents use GitHub without ever holding a GitHub token.

A daemon under its own unix account holds the tokens. Agents run under other accounts on the
same machine and reach it through `agent-broker mcp`, an MCP server over stdio. The daemon
identifies the caller by its unix account and enforces rules that GitHub's token permissions
cannot express, such as "only branches starting with `yourname/`" and "pull requests start as
drafts unless you allow otherwise".

It protects the tokens and limits what can be done with them through the broker. It does
**not** make agent-written code safe to run: anything a build executes runs with the
permissions of whoever builds it, in CI or on a desktop. Agents must run under accounts other
than your own login, without sudo and without membership in groups that amount to root
(`docker`, `lxd`, ...).

## Status

The daemon, caller identity, all tools and the web interface work. Packaging does not exist
yet, so the daemon's account, its run directory and its start are set up by hand, as
`docs/manual-test.md` shows. Everything after that is done in the browser.

Still missing: an HTTPS listener (the web interface is reached through a forwarded unix
socket), authenticator-app codes for logging in, and a build on macOS.

## Setting up

1. Start the daemon under its own account (see `docs/manual-test.md`).
2. On its first start it writes a one-time link to its log, with the line for `~/.ssh/config`
   that forwards the web interface to your machine. Open the link and create the first admin.
   Whoever can read that log can do this, so agent accounts must not be able to.
3. Under **Repos**, add a repo with a fine-grained token and a branch prefix.
4. Under **Linked accounts**, get a link code, run `agent-broker link` as the agent's unix
   account, type the code, and confirm on the page.
5. Give the agent's harness the MCP server `{"command": "agent-broker", "args": ["mcp"]}`.

Pull requests that agents open are drafts, and marking them ready for review is left to you.
Where that is in the way, tick `github_pr_ready` in the repo entry's tools: agents can then
open pull requests ready for review, and take any draft from a branch with the prefix out of
draft. `github_pr_retarget`, also off at first, lets them change the
branch that such a pull request goes into. Merging stays with you either way.

### Someone else's repo

To have agents work on a repo you cannot push to, fork it on GitHub and add the fork, ticking
"This is my fork, and pull requests go to the repo it was forked from". Agents then push to
your fork, under the branch prefix, and open and follow pull requests in the other repo.
`github_fetch` gets every branch without the prefix from the other repo, so agents start from
its current state and not from your fork's copy of it.

Keep the fork's default branch up to date with the other repo ("Sync fork" on GitHub). GitHub
refuses a push that brings workflow files the fork does not have yet, unless the token has
the `workflow` scope, and a branch started from the other repo's newer state can do that.

A fine-grained token cannot open pull requests in a repo that is not yours. This needs a
classic token with the `public_repo` scope. That token could write to all your public repos;
the broker holds it to the one fork and its prefix.

If you are locked out, `agent-broker reset-login USERNAME`, run as the daemon's account, prints
a one-time link to set a new password. Making the link logs that user out everywhere at once.

## Layout

| Path | Contents |
|---|---|
| `src/dispatch.rs` | Decides about and runs every call; audit and scrubbing |
| `src/daemon.rs` | Startup checks, agent socket |
| `src/shim.rs` | The MCP server; runs as the agent and is untrusted |
| `src/github/` | The GitHub service. `local.rs` is the shim's half |
| `src/web/` | The web interface: sessions, pages, and what they change |
| `src/db.rs` | Database |
| `src/platform.rs` | Everything that differs between operating systems |
