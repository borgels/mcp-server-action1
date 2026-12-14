import { z } from 'zod/v4';
import { writeGatewayAuditEvent } from './audit.js';
import type { Action1GatewayClient } from './client.js';
import {
  checkConnection,
  GATEWAY_MAX_LIMIT,
  getEndpoint,
  getInstalledSoftware,
  getReportData,
  listEndpointGroups,
  listEndpoints,
  listOrganizations,
  listReports,
  listUpdates,
  listVulnerabilities,
  missingUpdatesOverview,
  OVERVIEW_MAX_ENDPOINTS,
  STALE_DAYS,
  setUpdateApprovals,
  listAutomations,
  listSoftwareRepository,
  deployUpdates,
  deploySoftware,
  deleteAutomation,
  runAutomation,
  uninstallSoftware,
  MAX_TARGETS,
  MAX_UNINSTALL_TARGETS,
} from './ops.js';
import { currentInstancePolicy, currentOfferedTools, TOOL_PREFIX } from './scope.js';

/**
 * The tools of the embedded gateway (src/gateway.ts): one table with the
 * definition, the strict input schema, the Action1 requests each tool may
 * make and the handler. Reads, and the everyday changes of an IT
 * administrator: approving or declining updates, deploying updates or a
 * package from the software repository to named computers, and
 * running an automation an Action1 administrator has already set up. No tool
 * writes a script or an action, opens a remote session, or changes settings,
 * users or roles. Two tools are marked destructive: delete_automation deletes a
 * scheduled automation that has never run, and uninstall_software removes one
 * program, checked as installed, from named computers. A run always belongs to one
 * organization and names its targets ("all" is refused), except
 * run_automation without targets, which uses the automation's own. The host
 * decides per role who gets which tool; every change is a `write` tool, off
 * unless the host's policy enables writes. The MCP server's own tools
 * (src/tools/action1.ts) are unchanged.
 */

export type GatewayRiskLevel = 'read' | 'write' | 'destructive';

export interface GatewayUpstreamOperation {
  readonly method: 'GET' | 'POST' | 'DELETE';
  readonly path: string;
}

export interface GatewayTool {
  /** Name without the prefix. */
  name: string;
  title: string;
  description: string;
  riskLevel: GatewayRiskLevel;
  /** The first line of a successful result's text. */
  summary: string;
  upstream: readonly GatewayUpstreamOperation[];
  broad?: boolean;
  schema: z.ZodObject;
  /**
   * The fixed form of the tool's answer (MCP outputSchema), when it has one. The catalog carries it as JSON Schema; an
   * answer that does not fit it is passed on as text only, without structuredContent (src/gateway.ts).
   */
  outputSchema?: z.ZodObject;
  run: (client: Action1GatewayClient, input: Record<string, unknown>) => Promise<unknown>;
}

const TOKEN: GatewayUpstreamOperation = { method: 'POST', path: '/oauth2/token' };
const get = (path: string): GatewayUpstreamOperation => ({ method: 'GET', path });
const post = (path: string): GatewayUpstreamOperation => ({ method: 'POST', path });
const del = (path: string): GatewayUpstreamOperation => ({ method: 'DELETE', path });

const id = (what: string) => z.string().trim().min(1).max(200).describe(what);
const orgId = id('Organization id from list_organizations, or "all" for every organization the credentials can see.');
const pageShape = {
  search: z.string().trim().min(1).max(200).optional().describe('Text matched against any field (case-insensitive).'),
  limit: z.number().int().min(1).max(GATEWAY_MAX_LIMIT).optional().describe('Rows per page (default 50, at most 100).'),
  from: z.number().int().min(0).max(1_000_000).optional().describe('Offset: the nextFrom of the previous page.'),
};
const status3 = z.enum(['SUCCESS', 'WARNING', 'ERROR']);
const oneOrgId = id('Organization id from list_organizations (one organization, not "all").');
const targetsOf = (max: number) =>
  z
    .array(
      z.strictObject({
        type: z.enum(['endpoint']).describe('A computer (id from list_endpoints). Groups are not targets: a group can hold every computer.'),
        id: id('Endpoint id.'),
      }),
    )
    .min(1)
    .max(max)
    .describe('The computers, named one by one (list_endpoint_groups with members gives a group\'s computers).');
const targetList = targetsOf(MAX_TARGETS);
const packageList = (from: string) =>
  z
    .array(
      z.strictObject({
        packageId: id(`Package id from ${from}.`),
        version: z.string().trim().min(1).max(100).describe(`The version as ${from} shows it.`),
      }),
    )
    .min(1)
    .max(50);

const defineTools = (tools: GatewayTool[]): GatewayTool[] => tools;

const statusCode = z.enum(['SUCCESS', 'WARNING', 'ERROR']);
const whole = z.number().int().min(0);
/** The answer of missing_updates_overview. A value Action1 did not give is null, never left out. */
export const MISSING_UPDATES_OVERVIEW_OUTPUT = z.strictObject({
  organizationId: z.string().describe('The organization asked about, or "all".'),
  readAt: z.string().describe('When the computers were read, ISO 8601 in UTC.'),
  complete: z.boolean().describe(`False when there are more than ${OVERVIEW_MAX_ENDPOINTS} computers, or a page or an entry could not be read: the totals then cover only the computers read.`),
  totals: z.strictObject({
    // The sums add the counts Action1 gave; a count it did not give adds nothing.
    endpoints: whole.describe('Computers read.'),
    withMissingUpdates: whole,
    withMissingCritical: whole,
    offline: whole.describe('Online status ERROR or connection Disconnected.'),
    stale: whole.describe(`Not seen for more than ${STALE_DAYS} days.`),
    rebootRequired: whole,
    missingUpdates: whole.describe('Missing updates over all computers read (critical and other).'),
    missingCritical: whole,
    vulnerabilities: whole,
    vulnerabilitiesCritical: whole,
  }),
  rowsTotal: whole.describe(`Computers that miss updates or are stale; rows holds the first of them.`),
  rows: z.array(
    z.strictObject({
      id: z.string().nullable().describe('Endpoint id, for get_endpoint and deploy_updates.'),
      name: z.string(),
      organizationId: z.string().nullable(),
      os: z.string().nullable(),
      user: z.string().nullable().describe('The logged-in user name (null when it looks like a mail address).'),
      connection: z.enum(['Connected', 'Disconnected', 'Pending Uninstall']).nullable(),
      onlineStatus: statusCode.nullable(),
      lastSeen: z.string().nullable().describe('ISO 8601 in UTC.'),
      stale: z.boolean().describe(`Not seen for more than ${STALE_DAYS} days.`),
      updateStatus: statusCode.nullable().describe('ERROR: critical updates missing; WARNING: other updates missing.'),
      missingUpdates: whole.nullable().describe('Critical and other; null unless Action1 gave both counts.'),
      missingCritical: whole.nullable(),
      missingOther: whole.nullable(),
      rebootRequired: z.boolean().nullable(),
      vulnerabilities: whole.nullable().describe('Critical and other; null unless Action1 gave both counts.'),
      vulnerabilitiesCritical: whole.nullable(),
      vulnerabilitiesOther: whole.nullable(),
    }),
  ).max(100),
});

export const GATEWAY_TOOLS: readonly GatewayTool[] = defineTools([
  {
    name: 'search_capabilities',
    title: 'Search Action1 capabilities',
    description: 'Find the Action1 tools this connection offers.',
    riskLevel: 'read',
    summary: 'Action1 capabilities.',
    upstream: [],
    schema: z.strictObject({
      query: z.string().trim().max(500).default(''),
      limit: z.number().int().min(1).max(50).default(20),
    }),
    run: async (_client, input) => searchCapabilities(String(input.query ?? ''), Number(input.limit ?? 20)),
  },
  {
    name: 'check_connection',
    title: 'Check Action1 connection',
    description: 'Verify that Action1 accepts the API credentials, and count the organizations they can see.',
    riskLevel: 'read',
    summary: 'Action1 connection checked.',
    upstream: [TOKEN, get('/organizations')],
    schema: z.strictObject({}),
    run: client => checkConnection(client),
  },
  {
    name: 'list_organizations',
    title: 'List Action1 organizations',
    description: 'List the organizations the credentials can see (id, name, description). Other tools need an organization id.',
    riskLevel: 'read',
    summary: 'Action1 organizations.',
    upstream: [TOKEN, get('/organizations')],
    schema: z.strictObject({ ...pageShape }),
    run: (client, input) => listOrganizations(client, input),
  },
  {
    name: 'list_endpoints',
    title: 'List Action1 endpoints',
    description:
      'List managed computers: name, OS, connection and online status, last seen, last boot, reboot required, update and vulnerability status with counts of missing critical and other updates, and the logged-in user name. IP and MAC addresses, serial numbers and custom attributes are not returned.',
    riskLevel: 'read',
    summary: 'Action1 endpoints.',
    upstream: [TOKEN, get('/endpoints/managed/{orgId}')],
    schema: z.strictObject({
      orgId,
      status: z.enum(['Connected', 'Disconnected', 'Pending Uninstall']).optional(),
      onlineStatus: status3.optional(),
      updateStatus: status3.optional().describe('ERROR: critical updates missing; WARNING: other updates missing.'),
      vulnerabilityStatus: status3.optional(),
      rebootRequired: z.enum(['Yes', 'No']).optional(),
      ...pageShape,
    }),
    run: (client, input) => listEndpoints(client, input as never),
  },
  {
    name: 'missing_updates_overview',
    title: 'Action1 computers missing updates',
    description: `Which computers miss updates, in one call: reads every computer of the organization (up to ${OVERVIEW_MAX_ENDPOINTS}), counts them (missing updates, critical, offline, not seen for ${STALE_DAYS} days, restart needed, vulnerabilities) and lists the computers that miss updates or have not been seen for ${STALE_DAYS} days, most critical updates missing first. Times are ISO 8601 in UTC.`,
    riskLevel: 'read',
    summary: 'Action1 computers missing updates.',
    upstream: [TOKEN, get('/endpoints/managed/{orgId}')],
    schema: z.strictObject({
      orgId,
      limit: z.number().int().min(1).max(100).optional().describe('Computers listed in rows (default 25, at most 100); the totals always cover all.'),
    }),
    outputSchema: MISSING_UPDATES_OVERVIEW_OUTPUT,
    run: (client, input) => missingUpdatesOverview(client, input as never),
  },
  {
    name: 'get_endpoint',
    title: 'Get Action1 endpoint',
    description: 'Fetch one managed computer, and with includeMissingUpdates the updates it is missing (up to 100).',
    riskLevel: 'read',
    summary: 'Action1 endpoint.',
    upstream: [TOKEN, get('/endpoints/managed/{orgId}/{endpointId}'), get('/endpoints/managed/{orgId}/{endpointId}/missing-updates')],
    schema: z.strictObject({
      orgId,
      endpointId: id('Endpoint id from list_endpoints.'),
      includeMissingUpdates: z.boolean().default(false),
    }),
    run: (client, input) => getEndpoint(client, input as never),
  },
  {
    name: 'list_endpoint_groups',
    title: 'List Action1 endpoint groups',
    description: 'List endpoint groups (id, name, description), one group by groupId, or with members the computers in it.',
    riskLevel: 'read',
    summary: 'Action1 endpoint groups.',
    upstream: [
      TOKEN,
      get('/endpoints/groups/{orgId}'),
      get('/endpoints/groups/{orgId}/{groupId}'),
      get('/endpoints/groups/{orgId}/{groupId}/contents'),
    ],
    schema: z.strictObject({
      orgId,
      groupId: id('Group id from list_endpoint_groups.').optional(),
      members: z.boolean().default(false).describe('With groupId: list the computers in the group.'),
      ...pageShape,
    }),
    run: (client, input) => listEndpointGroups(client, input as never),
  },
  {
    name: 'list_updates',
    title: 'List Action1 missing updates',
    description:
      'Updates missing on the computers (operating system and apps), each with its versions: release date, severity, type, approval status (New, Approved, Declined) and patch deadline. packageId fetches one update. The package and version ids are what set_update_approvals takes.',
    riskLevel: 'read',
    summary: 'Action1 missing updates.',
    upstream: [TOKEN, get('/updates/{orgId}'), get('/updates/{orgId}/{packageId}')],
    schema: z.strictObject({
      orgId,
      packageId: id('Update package id from list_updates.').optional(),
      approvalStatus: z.enum(['New', 'Approved', 'Declined']).optional(),
      securitySeverity: z.enum(['Critical', 'Important', 'Moderate', 'Low', 'Unspecified']).optional(),
      onlyLatest: z.boolean().optional().describe('Only the latest version of each update.'),
      ...pageShape,
    }),
    run: (client, input) => listUpdates(client, input as never),
  },
  {
    name: 'list_vulnerabilities',
    title: 'List Action1 vulnerabilities',
    description:
      'Known vulnerabilities (CVEs) on the computers: score, publication date, whether it is known to be exploited (CISA KEV), remediation status and deadline, number of computers and the software affected. cveId fetches one CVE; with detail=endpoints the computers it affects, with detail=remediations the compensating controls recorded for it.',
    riskLevel: 'read',
    summary: 'Action1 vulnerabilities.',
    upstream: [
      TOKEN,
      get('/vulnerabilities/{orgId}'),
      get('/vulnerabilities/{orgId}/{cveId}'),
      get('/vulnerabilities/{orgId}/{cveId}/endpoints'),
      get('/vulnerabilities/{orgId}/{cveId}/remediations'),
    ],
    schema: z.strictObject({
      orgId,
      cveId: z.string().trim().min(9).max(30).optional().describe('A CVE id such as CVE-2026-12345.'),
      detail: z.enum(['endpoints', 'remediations']).optional(),
      score: z.enum(['Critical', 'High', 'Medium', 'Low']).optional(),
      remediationStatus: z
        .enum(['Overdue', 'Due_soon', 'Overdue_due_soon', 'Due_later', 'Control_applied', 'All_except_control_applied'])
        .optional(),
      endpointId: id('Only vulnerabilities on this endpoint.').optional(),
      ...pageShape,
    }),
    run: (client, input) => listVulnerabilities(client, input as never),
  },
  {
    name: 'get_installed_software',
    title: 'Get Action1 installed software',
    description:
      'Installed software across the organization (name, vendor, version, platform, number of computers, update status), or on one computer with endpointId.',
    riskLevel: 'read',
    summary: 'Action1 installed software.',
    upstream: [TOKEN, get('/installed-software/{orgId}/data'), get('/installed-software/{orgId}/data/{endpointId}')],
    schema: z.strictObject({ orgId, endpointId: id('Endpoint id from list_endpoints.').optional(), ...pageShape }),
    run: (client, input) => getInstalledSoftware(client, input as never),
  },
  {
    name: 'list_reports',
    title: 'List Action1 reports',
    description: 'List the built-in and custom reports (id, name, description). get_report_data reads one.',
    riskLevel: 'read',
    summary: 'Action1 reports.',
    upstream: [TOKEN, get('/reports/all')],
    schema: z.strictObject({ ...pageShape }),
    run: (client, input) => listReports(client, input),
  },
  {
    name: 'get_report_data',
    title: 'Get Action1 report data',
    description:
      'The rows of one report for an organization. Only the inventory, update and vulnerability columns are returned, never another column, and never a value that looks like a mail, IP or MAC address (in a version column, four numbers with dots are kept as a version).',
    riskLevel: 'read',
    summary: 'Action1 report data.',
    upstream: [TOKEN, get('/reportdata/{orgId}/{reportId}/data')],
    schema: z.strictObject({ orgId, reportId: id('Report id from list_reports.'), ...pageShape }),
    run: (client, input) => getReportData(client, input as never),
  },
  {
    name: 'list_automations',
    title: 'List Action1 automations',
    description:
      'Automations an administrator has set up (kind=schedules) or their runs (kind=instances): id, name, status, schedule, last and next run, targets (ids and types) and action names and templates. Never the action parameters (script text included). With automationId one automation or run; with kind=instances and endpointResults the status of the run on each computer.',
    riskLevel: 'read',
    summary: 'Action1 automations.',
    upstream: [
      TOKEN,
      get('/automations/schedules/{orgId}'),
      get('/automations/schedules/{orgId}/{automationId}'),
      get('/automations/instances/{orgId}'),
      get('/automations/instances/{orgId}/{automationId}'),
      get('/automations/instances/{orgId}/{automationId}/endpoint-results'),
    ],
    schema: z.strictObject({
      orgId,
      kind: z.enum(['schedules', 'instances']),
      automationId: id('Automation or run id from list_automations.').optional(),
      endpointResults: z.boolean().default(false).describe('With kind=instances and automationId: the status on each computer.'),
      ...pageShape,
    }),
    run: (client, input) => listAutomations(client, input as never),
  },
  {
    name: 'list_software_repository',
    title: 'List Action1 software repository',
    description:
      'Packages in the software repository that can be deployed (id, name, vendor, description, platform, built-in), and with packageId one package with its versions. The package id and version are what deploy_software takes.',
    riskLevel: 'read',
    summary: 'Action1 software repository.',
    upstream: [TOKEN, get('/software-repository/{orgId}'), get('/software-repository/{orgId}/{packageId}')],
    schema: z.strictObject({ orgId, packageId: id('Package id from list_software_repository.').optional(), ...pageShape }),
    run: (client, input) => listSoftwareRepository(client, input as never),
  },
  {
    name: 'set_update_approvals',
    title: 'Set Action1 update approvals',
    description:
      'Approve or decline update versions for one organization, or set them back to New. Approved updates are what Action1’s own schedules install; nothing is installed by this call. Package and version ids come from list_updates. The organization "all" is refused.',
    riskLevel: 'write',
    summary: 'Action1 update approvals set.',
    upstream: [TOKEN, post('/updates/{orgId}/approvals')],
    schema: z.strictObject({
      orgId: id('Organization id from list_organizations (one organization, not "all").'),
      approvalStatus: z.enum(['Approved', 'Declined', 'New']),
      packages: z
        .array(
          z.strictObject({
            packageId: id('Update package id from list_updates.'),
            versionId: id('Version id of that update from list_updates.'),
          }),
        )
        .min(1)
        .max(50),
    }),
    run: (client, input) => setUpdateApprovals(client, input as never),
  },
  {
    name: 'deploy_updates',
    title: 'Deploy Action1 updates',
    description:
      'Install missing updates now on named computers in one organization (at most 50), as an Action1 run. Package ids and versions come from list_updates. The computers do not restart unless allowReboot is true; then Action1 warns the user and restarts after four hours if needed. "all" is refused as organization and as target.',
    riskLevel: 'write',
    summary: 'Action1 update deployment started.',
    upstream: [TOKEN, post('/automations/instances/{orgId}')],
    schema: z.strictObject({
      orgId: oneOrgId,
      targets: targetList,
      packages: packageList('list_updates'),
      allowReboot: z.boolean().default(false).describe('Let Action1 restart the computers after warning the user.'),
    }),
    run: (client, input) => deployUpdates(client, input as never),
  },
  {
    name: 'deploy_software',
    title: 'Deploy Action1 software',
    description:
      'Install a package from the software repository now on named computers in one organization (at most 50), as an Action1 run, without restarting them. Package ids and versions come from list_software_repository. "all" is refused as organization and as target.',
    riskLevel: 'write',
    summary: 'Action1 software deployment started.',
    upstream: [TOKEN, post('/automations/instances/{orgId}')],
    schema: z.strictObject({ orgId: oneOrgId, targets: targetList, packages: packageList('list_software_repository') }),
    run: (client, input) => deploySoftware(client, input as never),
  },
  {
    name: 'run_automation',
    title: 'Run Action1 automation now',
    description:
      'Run an automation an Action1 administrator has already set up (kind=schedules in list_automations), now, with its own actions, which may run scripts, deploy software or restart computers. Without targets it runs on the computers of the automation (refused when it is set up for all computers, a group or more than 50); with targets only on those computers (at most 50). Nothing here writes a script or an action. One organization, never "all".',
    riskLevel: 'write',
    summary: 'Action1 automation run started.',
    upstream: [TOKEN, get('/automations/schedules/{orgId}/{automationId}'), post('/automations/instances/{orgId}')],
    schema: z.strictObject({
      orgId: oneOrgId,
      automationId: id('Automation id from list_automations (kind=schedules).'),
      targets: targetList.optional().describe('Only these computers instead of those of the automation.'),
    }),
    run: (client, input) => runAutomation(client, input as never),
  },
  {
    name: 'delete_automation',
    title: 'Delete Action1 automation that never ran',
    description:
      'Delete a scheduled automation (kind=schedules in list_automations) that has never run. This cannot be undone. Reads it first and refuses one whose last run or last instance is set or not given, or whose deployment statuses are not an empty list: an automation that has run has history in Action1. Reads it again after: deleted is true only when Action1 no longer finds it, otherwise "unknown". One organization, never "all".',
    riskLevel: 'destructive',
    summary: 'Action1 automation delete: see deleted for the outcome.',
    upstream: [
      TOKEN,
      get('/automations/schedules/{orgId}/{automationId}'),
      get('/automations/schedules/{orgId}/{automationId}/deployment-statuses'),
      del('/automations/schedules/{orgId}/{automationId}'),
    ],
    schema: z.strictObject({ orgId: oneOrgId, automationId: id('Automation id from list_automations (kind=schedules).') }),
    run: (client, input) => deleteAutomation(client, input as never),
  },
  {
    name: 'uninstall_software',
    title: 'Uninstall software from Action1 computers',
    description:
      'Uninstall one program now from named computers in one organization (at most 10), as an Action1 run with its Uninstall Software action, without restarting them. Name the program exactly as get_installed_software lists it (with endpointId), and the version when more than one is installed. Reads the installed software of every named computer first and refuses, sending nothing, when the program is not installed there under that name and version, when the computers have different versions, or when Action1 does not say it can uninstall it (Windows, exe, msi or msix install, _AutoUninstall yes). Never a wildcard, a range or a group. After starting the run it reads its status once: each computer is queued, running, succeeded, failed or unknown, as Action1 states it; only succeeded means Action1 reports the program uninstalled. Reinstalling is a new deployment. One organization, never "all".',
    riskLevel: 'destructive',
    summary: 'Action1 uninstall started: see computers for what happened on each.',
    upstream: [
      TOKEN,
      get('/installed-software/{orgId}/data/{endpointId}'),
      post('/automations/instances/{orgId}'),
      get('/automations/instances/{orgId}/{automationId}/endpoint-results'),
    ],
    schema: z.strictObject({
      orgId: oneOrgId,
      targets: targetsOf(MAX_UNINSTALL_TARGETS),
      program: z.strictObject({
        name: z.string().trim().min(1).max(250).describe('The program name exactly as get_installed_software lists it (Name). No wildcards.'),
        version: z
          .string()
          .trim()
          .min(1)
          .max(100)
          .optional()
          .describe('The exact version as get_installed_software lists it (Version). Needed when more than one is installed.'),
      }),
    }),
    run: (client, input) => uninstallSoftware(client, input as never),
  },
]);

export const GATEWAY_TOOL_NAMES: readonly string[] = GATEWAY_TOOLS.map(tool => `${TOOL_PREFIX}${tool.name}`);

/** The offered tools whose title or description shares a word with the query, best first; all of them without one. */
function searchCapabilities(query: string, limit: number): unknown {
  const offered = currentOfferedTools();
  const words = (text: string) => text.toLowerCase().split(/[^a-z0-9]+/).filter(word => word.length >= 3);
  const asked = words(query);
  const scored = GATEWAY_TOOLS.filter(tool => offered?.has(`${TOOL_PREFIX}${tool.name}`) ?? true).map((tool, order) => {
    const own = new Set(words(`${tool.name} ${tool.title} ${tool.description}`));
    return { tool, order, score: asked.filter(word => own.has(word)).length };
  });
  const hits = asked.length === 0 ? scored : scored.filter(entry => entry.score > 0).sort((a, b) => b.score - a.score || a.order - b.order);
  return {
    query,
    tools: hits.slice(0, limit).map(({ tool }) => ({
      name: tool.name,
      title: tool.title,
      description: tool.description,
      riskLevel: tool.riskLevel,
    })),
  };
}

/** Whether the instance's policy lets this tool run. Always under a host policy (src/gateway.ts). */
function checkPolicy(tool: GatewayTool): { allowed: boolean; reason: string } {
  const policy = currentInstancePolicy();
  const name = `${TOOL_PREFIX}${tool.name}`;
  if (!policy) return { allowed: false, reason: 'no instance policy' };
  if (policy.disabledTools.has(name)) return { allowed: false, reason: 'tool is disabled on this instance by the embedding host' };
  if (tool.riskLevel === 'read') return { allowed: true, reason: 'read tool' };
  return policy.enableWrites
    ? { allowed: true, reason: 'writes enabled by the embedding host' }
    : { allowed: false, reason: 'writes are disabled. The embedding host has not enabled writes for this instance.' };
}

/** The ids a call is about (hashed in the audit record). */
function auditTarget(input: Record<string, unknown>): unknown {
  return {
    orgId: input.orgId,
    endpointId: input.endpointId,
    groupId: input.groupId,
    packageId: input.packageId,
    cveId: input.cveId,
    reportId: input.reportId,
    approvalStatus: input.approvalStatus,
    packages: input.packages,
    automationId: input.automationId,
    kind: input.kind,
    targets: input.targets,
    allowReboot: input.allowReboot,
  };
}

/** Runs a gateway tool: the host's policy first, then the audit's start record, the call, and its finish or error. */
export async function runGatewayTool(tool: GatewayTool, client: Action1GatewayClient, input: Record<string, unknown>): Promise<unknown> {
  const name = `${TOOL_PREFIX}${tool.name}`;
  const target = auditTarget(input);
  const policy = checkPolicy(tool);
  if (!policy.allowed) {
    await writeGatewayAuditEvent({ tool: name, action: 'policy_denied', target, reason: policy.reason });
    throw new Error(`Refused: ${policy.reason}.`);
  }
  await writeGatewayAuditEvent({ tool: name, action: 'start', target, reason: policy.reason });
  try {
    // A read tool gets a view of the client that cannot send a change.
    const view =
      tool.riskLevel === 'read'
        ? (Object.assign(Object.create(client) as Action1GatewayClient, {
            post: async () => {
              throw new Error(`Read tool ${tool.name} attempted a change in Action1; refused.`);
            },
            delete: async () => {
              throw new Error(`Read tool ${tool.name} attempted a change in Action1; refused.`);
            },
          }) as Action1GatewayClient)
        : client;
    const result = await tool.run(view, input);
    await writeGatewayAuditEvent({ tool: name, action: 'finish', target, status: 'ok' });
    return result;
  } catch (error) {
    await writeGatewayAuditEvent({ tool: name, action: 'error', target, status: 'error', error });
    throw error;
  }
}
