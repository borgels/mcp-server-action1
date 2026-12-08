# mcp-server-action1

A [Model Context Protocol](https://modelcontextprotocol.io) server for the [Action1](https://www.action1.com/api-documentation/) endpoint management (RMM/patching) REST API 3.0. It lets Claude, or any other MCP-capable assistant, answer questions about the computers an IT team manages in Action1: which are missing updates, which are exposed to known vulnerabilities, what software is installed, and how automations ran. When changes are turned on, it can approve or decline updates.

This is an independent, unofficial project. It is not developed, endorsed or supported by Action1.

> **Disclaimer:** "Action1" and the
> Action1 API are referenced only to describe what this server talks to. You need
> your own Action1 credentials, and use of the Action1 API is subject to Action1's
> own terms.

- **Reads by default.** The one change tool, approving updates, runs only when you turn it on.
- **No remote code.** Nothing runs scripts, opens remote sessions, changes the software repository or manages users and roles.
- **Built to be run for others.** The client secret and tokens are kept out of errors, logs and results, and a host can embed the tools and act for the person asking.

## What you can ask

The answers below are shortened. The company, computers and numbers are made up.

**"Which computers are missing critical updates?"**
> 7 of 112 computers: 4 laptops in Sales miss the latest Windows cumulative update, and 3 servers miss a critical update for their database software. 2 of them also need a restart.

Uses `action1_list_endpoints` and `action1_list_updates`.

**"Are we exposed to any vulnerabilities on CISA's known-exploited list?"**
> Yes, 2: one in an old PDF reader on 5 computers, and one in a VPN client on 2. Both are fixed by updates that are already approved.

Uses `action1_list_vulnerabilities`.

**"Which computers have not been seen for two weeks?"**
> 3: RECEPTION-02 (last seen 19 days ago), WH-SCANNER-1 (16 days) and LAPTOP-JN (15 days).

Uses `action1_list_endpoints`.

**"Did last night's patch automation succeed everywhere?"**
> It ran on 48 computers: 45 succeeded, 2 failed and 1 was offline.

Uses `action1_list_automations`.

**"Approve the new browser update for the Copenhagen organization."**
> Approved version 131.0 for that organization. Nothing is installed by the approval itself.

Uses `action1_set_update_approvals`.

## What it covers

| Area | What the assistant can do |
|---|---|
| Computers | Inventory, status, last seen, missing updates, endpoint groups |
| Updates | Missing updates with severity and approval status; approve or decline (opt-in) |
| Vulnerabilities | CVEs, affected computers and software, remediations |
| Software | Installed software and the software repository (read) |
| Automations and reports | Schedules, run history per computer, reports and their data, the audit log, the script library (read) |

Every tool is in [docs/tools.md](docs/tools.md).

## Quick start

Requires Node.js 22 or later and Action1 API credentials (Action1 console, Configuration → Users & API Credentials). Build from source:

```bash
git clone https://github.com/borgels/mcp-server-action1.git
cd mcp-server-action1
npm ci
npm run build
# the stdio server is then: node dist/stdio.js
```

Claude Code:

```bash
claude mcp add action1   --env ACTION1_CLIENT_ID=<client id> --env ACTION1_CLIENT_SECRET=<client secret>   --env ACTION1_BASE_URL=https://app.eu.action1.com/api/3.0   -- node /path/to/mcp-server-action1/dist/stdio.js
```

Claude Desktop (`claude_desktop_config.json`), or any client that launches stdio servers:

```json
{
  "mcpServers": {
    "action1": {
      "command": "node",
      "args": ["/path/to/mcp-server-action1/dist/stdio.js"],
      "env": {
        "ACTION1_CLIENT_ID": "<client id>",
        "ACTION1_CLIENT_SECRET": "<client secret>",
        "ACTION1_BASE_URL": "https://app.eu.action1.com/api/3.0"
      }
    }
  }
}
```

Set `ACTION1_BASE_URL` to your data-center region. Regions, the HTTP transport and the Docker image are described in [docs/configuration.md](docs/configuration.md).

## Security in short

- Every caller acts with the rights of one Action1 API identity. Scope those credentials, and put per-user access control in a gateway in front of the server.
- The client secret and tokens are sent only to the configured Action1 address; redirects are never followed.
- Text from Action1 can be written by anyone with access to it, so treat it as untrusted input.
- Computers, users and the audit log contain personal data, which reaches the language model your client uses.

The security model is in [docs/security.md](docs/security.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Documentation

- [docs/tools.md](docs/tools.md): the tools, what is deliberately left out, pagination and rate limits.
- [docs/configuration.md](docs/configuration.md): authentication and regions, Docker and the HTTP transport.
- [docs/security.md](docs/security.md): security model and notes.
- [docs/embedding.md](docs/embedding.md): running the tools inside your own application (`./gateway`) and its tool list.
- [docs/development.md](docs/development.md): running and testing locally.
- [CHANGELOG.md](CHANGELOG.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## License

The code is source-available under the [Functional Source License, Version 1.1, ALv2 Future License](LICENSE) (FSL-1.1-ALv2).

In plain words:

- **Allowed:** reading the code, running it, changing it, using it inside your own organisation (also commercially), using it for non-commercial education and research, and contributing changes back.
- **Not allowed:** making it, or something built from it, available to others as a commercial product or service that competes with it, for example a hosted service with the same functionality.
- **Becomes Apache-2.0:** each version is also licensed under the Apache License 2.0 from two years after it is released.
- **Earlier versions:** versions released before 0.5.0 were licensed under Apache-2.0 and remain so.

The terms in [LICENSE](LICENSE) are what apply; this summary does not replace them. See also [NOTICE](NOTICE).
