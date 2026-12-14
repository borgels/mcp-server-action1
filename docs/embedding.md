# Embedding (`./gateway`)

The package also exports an embeddable gateway for hosts (such as an MCP gateway with its own per-user authorization) that run one instance per tenant in one process:

```ts
import { createAction1Gateway, action1ToolCatalog } from 'mcp-server-action1/gateway';

const gateway = createAction1Gateway({
  clientId,          // the API client id (Action1 shows it as an e-mail-like id)
  clientSecret,      // the API client secret
  region: 'eu',      // eu | na | na2 | uk | au: one of Action1's fixed API addresses
  policy: { enableWrites: false, disabledTools: [], audit: record => log(record) },
});
const result = await gateway.callTool('list_endpoints', { orgId }, { caller: userId });
```

- **Nothing from the environment.** An instance reads no `ACTION1_*` variable: not the credentials, not `ACTION1_BASE_URL` (the region picks a fixed address; there is no free address), not the time limit (30 s unless `timeoutMs` is given), not `ACTION1_ENABLE_WRITES` or `ACTION1_AUDIT_LOG`.
- **Credentials.** The client secret passes key admission (printable ASCII, at least 16 characters, no 6-character piece shared with the package's own texts; refused without being quoted). The client id is checked for form and redacted as a whole value. The access and refresh tokens Action1 issues are added to the instance's redactor before use. Every result, error and audit record is redacted, and the sink check withholds any output that still holds a piece of a secret.
- **Network.** Only the region's API address; redirects are never followed; Action1's response bodies are never read into an error (errors start with `Action1 API request failed with HTTP <status>` and our own hint).
- **Policy.** `{ enableWrites, disabledTools, audit }` from the host (default: no writes, nothing disabled, no audit). The audit sink gets the caller as an HMAC pseudonym, the ids as a hash and errors as fixed codes; a tool whose start record fails does not run.
- **Failures.** An error result caused by an HTTP error from Action1 (or a refused redirect) carries `failure: { httpStatus, requestId? }`: the status, and Action1's request id only when a response header gives one as a UUID or hex id. Never the response body, Action1's error text or the input.
- **Catalog.** `action1ToolCatalog` is deeply frozen and lists, per tool, the definition, `upstream` (every Action1 request it may make, relative to `…/api/3.0`) `broad` (false for all) and, for a tool with a fixed answer form, `outputSchema`: a successful answer then has `structuredContent` in that form, and one that does not fit is passed on as text only.

## Tools in the gateway

Tools (reads are enabled by default, the writes are not):

| Tool | Kind | What |
| --- | --- | --- |
| `search_capabilities` | read | The tools this instance offers. |
| `check_connection` | read | Token request and a count of organizations. |
| `list_organizations` | read | Id, name, description. |
| `list_endpoints`, `get_endpoint` | read | Computers: name, OS, status, last seen, reboot required, update and vulnerability status, counts of missing updates, logged-in user name (left out when it is a mail address); optionally the missing updates. Never IP or MAC addresses, serials, directory groups, custom attributes or comments. |
| `missing_updates_overview` | read | Which computers miss updates, in one call: reads every computer of the organization (up to 1,000), gives totals (computers, with missing updates, with critical missing, offline, not seen for 30 days, restart needed, missing updates and vulnerabilities) and the computers that miss updates or have not been seen for 30 days, most critical first. Fixed answer form (`outputSchema`); `complete: false` when not every computer was read. Times ISO 8601 in UTC. |
| `list_endpoint_groups` | read | Groups (id, name, description) and their members. No filters or notification settings. |
| `list_updates` | read | Missing updates with versions, severity, approval status and patch deadline. No install switches or binaries. |
| `list_vulnerabilities` | read | CVEs with score, CISA KEV, remediation status, affected software; affected computers; recorded remediations (who by display name only). |
| `get_installed_software` | read | Name, vendor, version, platform, number of computers, update status, install type, and whether Action1 can uninstall it (`_AutoUninstall`). |
| `list_reports`, `get_report_data` | read | Reports and their rows: only named inventory, update and vulnerability columns, and never a value that looks like a mail, IP or MAC address (a version column keeps four numbers with dots as a version). |
| `list_automations` | read | Automations an administrator has set up and their runs: id, name, status, schedule, last and next run, targets (ids and types), action names and templates; the status of a run on each computer. Never the action parameters (script text included) or a run's output. |
| `list_software_repository` | read | Deployable packages (id, name, vendor, description, platform) and their versions. No install switches or files. |
| `set_update_approvals` | write | Approve, decline or reset to New update versions in one organization (never `all`). Nothing is installed by the call. |
| `deploy_updates` | write | Install missing updates now on named computers (1-50) in one organization. No restart unless `allowReboot`; then Action1 warns the user and restarts after four hours if needed. |
| `deploy_software` | write | Install a package from the software repository now on named computers (1-50) in one organization, without a restart. |
| `delete_automation` | destructive | Delete a scheduled automation that has never run. It reads the automation first and refuses one whose `last_run` or `last_instance` is set or not given, or whose deployment statuses are not read as an empty list; then sends `DELETE /automations/schedules/{orgId}/{automationId}` and reads again: `deleted: true` only on Action1's 404, otherwise `"unknown"`. Cannot be undone. |
| `run_automation` | write | Run an automation an Action1 administrator has already set up, now, with its own actions (which may run scripts, deploy software or restart computers), on its own targets or only on named computers (1-50). Its own targets are held to the same rules: an automation set up for every computer, for more than 50 targets or with filters is run only on named targets. |
| `uninstall_software` | destructive | Uninstall one program now from named computers (1-10) in one organization, as an Action1 run with its Uninstall Software action (`uninstall_program`), without a restart. The program is named exactly as `get_installed_software` lists it, with its version when more than one is installed. It first reads the installed software of every named computer and refuses, sending nothing, when the program is not installed there under that name and version, when the computers have different versions or install types, or when Action1 does not say it can uninstall it (Windows, an `exe`, `msi` or `msix` install, `_AutoUninstall` `yes`). Action1 gets the name, install type and one exact version, never a wildcard or a range. After the run starts it reads the run's results once: each computer is `queued`, `running`, `succeeded`, `failed` or `unknown`, with our own fixed text; only `succeeded` means Action1 reports the program uninstalled. |

A run always belongs to one organization; `all` is refused as organization and as target, and every target is a named computer, never a group, since a group can hold every computer (for `run_automation` without targets, the automation's own, checked the same way). `rebootMessage` (option) is the text Action1 shows before `deploy_updates` restarts a computer, for example in the company's language. No tool writes a script or an action: `run_automation` sends the automation's actions back to Action1 as Action1 gave them and never returns them. Nothing in the gateway opens remote sessions or changes settings, users or roles; the only software removed is one program by `uninstall_software`, checked as installed on each named computer first; and the only delete is `delete_automation` of an automation that never ran (an automation with runs, and a computer, have history in Action1 and are not deleted); the script library and the audit log are not offered. Which roles get the writes is the host's decision.
