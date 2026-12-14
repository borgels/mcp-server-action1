import { Action1GatewayHttpError, cveSegment, idSegment, type Action1GatewayClient, type QueryValue } from './client.js';

/**
 * The narrow operations of the embedded gateway (src/gateway/tools.ts).
 *
 * Every answer is projected onto an allowlist of fields before it leaves: a
 * field that is not named here is never passed on. So an endpoint's IP and MAC
 * addresses, serial number, directory groups and custom attributes are never
 * returned, nor the e-mail of whoever recorded a remediation, nor anything
 * Action1 adds later. Report rows keep only the columns named in
 * REPORT_COLUMNS, as plain values. A user name or report value that looks like
 * a mail, IP or MAC address is left out wherever it appears.
 */

type Json = Record<string, unknown>;
type Projection = Record<string, (value: unknown) => unknown>;

/** Largest page a gateway list asks for. */
export const GATEWAY_MAX_LIMIT = 100;
const DEFAULT_LIMIT = 50;

function asObject(value: unknown): Json | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Json) : undefined;
}

/** A string, number, boolean or null as it is; anything else is dropped. */
function plain(value: unknown): unknown {
  return value === null || ['string', 'number', 'boolean'].includes(typeof value) ? value : undefined;
}

/** Only the named fields of `source`, each through its projection; fields that come out undefined are left out. */
function pick(source: Json, projection: Projection): Json {
  const out: Json = {};
  for (const [field, project] of Object.entries(projection)) {
    if (!Object.hasOwn(source, field)) continue;
    const value = project(source[field]);
    if (value !== undefined) out[field] = value;
  }
  return out;
}

function projector(projection: Projection): (value: unknown) => Json {
  return value => pick(asObject(value) ?? {}, projection);
}

function listOf(project: (value: unknown) => unknown): (value: unknown) => unknown {
  return value => (Array.isArray(value) ? value.map(project) : undefined);
}

const COUNTS = projector({ critical: plain, other: plain });

const ORGANIZATION = projector({ id: plain, name: plain, description: plain });

const ENDPOINT_FIELDS: Projection = {
  id: plain,
  name: plain,
  device_name: plain,
  OS: plain,
  platform: plain,
  architecture: plain,
  manufacturer: plain,
  CPU_name: plain,
  RAM: plain,
  disk: plain,
  status: plain,
  online_status: plain,
  last_seen: plain,
  last_boot_time: plain,
  reboot_required: plain,
  update_status: plain,
  vulnerability_status: plain,
  missing_updates: COUNTS,
  vulnerabilities: COUNTS,
  agent_version: plain,
  subscription_status: plain,
  // The logged-in user name, but never when it is a mail address.
  user: safe,
  organization_id: plain,
};
const ENDPOINT = projector(ENDPOINT_FIELDS);
const GROUP_MEMBER = projector({ ...ENDPOINT_FIELDS, added_via: plain });
const GROUP = projector({ id: plain, name: plain, description: plain });

const UPDATE_VERSION = projector({
  id: plain,
  version: plain,
  release_date: plain,
  security_severity: plain,
  update_type: plain,
  approval_status: plain,
  update_sla_deadline: plain,
  update_sla_status: plain,
  security_CVE: plain,
  status: plain,
});
const UPDATE = projector({
  id: plain,
  name: plain,
  vendor: plain,
  update_type: plain,
  kb_number: plain,
  reboot_needed: plain,
  optional: plain,
  recommended: plain,
  size: plain,
  builtin: plain,
  versions: listOf(UPDATE_VERSION),
});

const SOFTWARE = projector({
  product_name: plain,
  platform: plain,
  endpoints_count: plain,
  versions: listOf(projector({ version: plain })),
});
const VULNERABILITY = projector({
  cve_id: plain,
  cvss_score: plain,
  base_severity: plain,
  published_date: plain,
  description: plain,
  remediation_status: plain,
  remediation_deadline: plain,
  endpoints_count: plain,
  cisa_kev: plain,
  organization_id: plain,
  software: listOf(SOFTWARE),
});
const VULNERABLE_ENDPOINT = projector({
  endpoint_id: plain,
  endpoint_name: plain,
  OS: plain,
  user: safe,
  organization_id: plain,
  software: listOf(SOFTWARE),
});
const REMEDIATION = projector({
  remediation_id: plain,
  product_name: plain,
  comment: plain,
  creation_date: plain,
  remediated_by: projector({ display_name: plain }),
});

const INSTALLED_FIELDS = new Set([
  'Name', 'Vendor', 'Version', 'Platform', 'Endpoints', 'Update Status', 'Install Type', 'Install Date', '_AutoUninstall',
]);
const INSTALLED_SOFTWARE = projector({
  id: plain,
  fields: value => {
    const fields = asObject(value);
    if (!fields) return undefined;
    return Object.fromEntries(Object.entries(fields).filter(([key, entry]) => INSTALLED_FIELDS.has(key) && plain(entry) !== undefined));
  },
});

const REPORT = projector({ id: plain, name: plain, description: plain, long_description: plain, builtin: plain, simple: plain });

/**
 * Report columns that are passed on, by name (compared without case, spaces, `_` or `-`): the inventory, update and
 * vulnerability columns of Action1's reports. Any other column is left out, whatever it holds.
 */
const REPORT_COLUMNS = new Set(
  [
    'Name', 'Endpoint', 'Endpoint Name', 'Device Name', 'Computer', 'OS', 'Operating System', 'Platform', 'Architecture',
    'Manufacturer', 'Model', 'Vendor', 'Product', 'Product Name', 'Software', 'Version', 'Installed Version',
    'Latest Version', 'Update', 'Update Name', 'Updates', 'KB', 'KB Number', 'Title', 'Category', 'Type', 'Update Type',
    'Severity', 'Security Severity', 'Approval Status', 'Release Date', 'Status', 'Update Status', 'Online Status',
    'Reboot Required', 'Last Seen', 'Last Boot Time', 'Last Update', 'Missing Updates', 'Missing Critical Updates',
    'Missing Other Updates', 'Endpoints', 'Endpoints Count', 'Count', 'Total', 'CVE', 'CVE ID', 'CVSS', 'CVSS Score',
    'Score', 'Vulnerabilities', 'Remediation Status', 'Remediation Deadline', 'CISA KEV', 'Organization', 'Group',
    'Agent Version', 'Disk', 'Free Space', 'RAM', 'CPU', 'Warranty', 'Install Date',
  ].map(column => column.toLowerCase().replace(/[\s_-]/g, '')),
);

/** A value that looks like a mail address, an IP or MAC address: never passed on, whatever its field. */
/** A mail address (any text with an @), an IP or MAC address. */
const MAIL = /@/;
const IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
const MAC_OR_IPV6 = /\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b|(?:[0-9a-f]{1,4}:){4,7}[0-9a-f]{1,4}|[0-9a-f]{0,4}::[0-9a-f]{0,4}/i;

/** A plain value, unless it looks like a mail, IP or MAC address. */
function safe(value: unknown): unknown {
  const kept = plain(value);
  return typeof kept === 'string' && (MAIL.test(kept) || IPV4.test(kept) || MAC_OR_IPV6.test(kept)) ? undefined : kept;
}

/** A version: four numbers have the shape of an IP address and are kept, but never a mail or MAC address. */
function safeVersion(value: unknown): unknown {
  const kept = plain(value);
  return typeof kept === 'string' && (MAIL.test(kept) || MAC_OR_IPV6.test(kept)) ? undefined : kept;
}

const REPORT_ROW = projector({
  id: plain,
  fields: value => {
    const fields = asObject(value);
    if (!fields) return undefined;
    return Object.fromEntries(
      Object.entries(fields).filter(
        ([key, entry]) => {
          const column = key.toLowerCase().replace(/[\s_-]/g, '');
          const kept = column.includes('version') ? safeVersion(entry) : safe(entry);
          return REPORT_COLUMNS.has(column) && kept !== undefined;
        },
      ),
    );
  },
});

interface ResultPage {
  items?: unknown;
  total_items?: unknown;
}

function pageQuery(input: { limit?: number; from?: number; search?: string }): Record<string, QueryValue> {
  return {
    limit: Math.min(input.limit ?? DEFAULT_LIMIT, GATEWAY_MAX_LIMIT),
    from: input.from ?? 0,
    filter: input.search,
  };
}

/** A result page as the gateway returns it: the projected items, the total and the offset of the next page. */
function page(raw: unknown, from: number, project: (value: unknown) => unknown): Json {
  const result = (asObject(raw) ?? {}) as ResultPage;
  const items = Array.isArray(result.items) ? result.items.map(project) : [];
  const total = typeof result.total_items === 'number' ? result.total_items : Number(result.total_items);
  const out: Json = { items, from };
  if (Number.isFinite(total)) {
    out.total = total;
    if (from + items.length < total) out.nextFrom = from + items.length;
  }
  return out;
}

async function listPage(
  client: Action1GatewayClient,
  path: string,
  input: { limit?: number; from?: number; search?: string },
  project: (value: unknown) => unknown,
  extra: Record<string, QueryValue> = {},
): Promise<Json> {
  const from = input.from ?? 0;
  return page(await client.get(path, { ...pageQuery(input), ...extra }), from, project);
}

const org = (orgId: string) => idSegment(orgId, 'orgId');

export async function checkConnection(client: Action1GatewayClient): Promise<Json> {
  const result = (asObject(await client.get('/organizations', { limit: 1, from: 0 })) ?? {}) as ResultPage;
  const total = typeof result.total_items === 'number' ? result.total_items : Number(result.total_items);
  return { connected: true, organizations: Number.isFinite(total) ? total : Array.isArray(result.items) ? result.items.length : 0 };
}

export interface PageInput {
  limit?: number;
  from?: number;
  search?: string;
}

export function listOrganizations(client: Action1GatewayClient, input: PageInput): Promise<Json> {
  return listPage(client, '/organizations', input, ORGANIZATION);
}

export function listEndpoints(
  client: Action1GatewayClient,
  input: PageInput & {
    orgId: string;
    status?: string;
    onlineStatus?: string;
    updateStatus?: string;
    vulnerabilityStatus?: string;
    rebootRequired?: string;
  },
): Promise<Json> {
  return listPage(client, `/endpoints/managed/${org(input.orgId)}`, input, ENDPOINT, {
    status: input.status,
    online_status: input.onlineStatus,
    update_status: input.updateStatus,
    vulnerability_status: input.vulnerabilityStatus,
    reboot_required: input.rebootRequired,
  });
}

export async function getEndpoint(
  client: Action1GatewayClient,
  input: { orgId: string; endpointId: string; includeMissingUpdates?: boolean },
): Promise<Json> {
  const base = `/endpoints/managed/${org(input.orgId)}/${idSegment(input.endpointId, 'endpointId')}`;
  const endpoint = ENDPOINT(await client.get(base));
  if (!input.includeMissingUpdates) return endpoint;
  const missing = await listPage(client, `${base}/missing-updates`, { limit: GATEWAY_MAX_LIMIT }, UPDATE);
  return { ...endpoint, missingUpdates: missing };
}

export async function listEndpointGroups(
  client: Action1GatewayClient,
  input: PageInput & { orgId: string; groupId?: string; members?: boolean },
): Promise<Json> {
  const base = `/endpoints/groups/${org(input.orgId)}`;
  if (input.groupId) {
    const groupPath = `${base}/${idSegment(input.groupId, 'groupId')}`;
    return input.members ? listPage(client, `${groupPath}/contents`, input, GROUP_MEMBER) : GROUP(await client.get(groupPath));
  }
  return listPage(client, base, input, GROUP);
}

export async function listUpdates(
  client: Action1GatewayClient,
  input: PageInput & {
    orgId: string;
    packageId?: string;
    approvalStatus?: string;
    securitySeverity?: string;
    onlyLatest?: boolean;
  },
): Promise<Json> {
  const extra = {
    approval_status: input.approvalStatus,
    security_severity: input.securitySeverity,
    only_latest: input.onlyLatest === undefined ? undefined : input.onlyLatest ? 'Yes' : 'No',
  };
  if (input.packageId) {
    const raw = await client.get(`/updates/${org(input.orgId)}/${idSegment(input.packageId, 'packageId')}`, {
      ...pageQuery(input),
      ...extra,
    });
    return Array.isArray(asObject(raw)?.items) ? page(raw, input.from ?? 0, UPDATE) : UPDATE(raw);
  }
  return listPage(client, `/updates/${org(input.orgId)}`, input, UPDATE, extra);
}

export async function listVulnerabilities(
  client: Action1GatewayClient,
  input: PageInput & {
    orgId: string;
    cveId?: string;
    detail?: 'endpoints' | 'remediations';
    score?: string;
    remediationStatus?: string;
    endpointId?: string;
  },
): Promise<Json> {
  const base = `/vulnerabilities/${org(input.orgId)}`;
  if (input.cveId) {
    const cvePath = `${base}/${cveSegment(input.cveId)}`;
    if (input.detail === 'endpoints') return listPage(client, `${cvePath}/endpoints`, input, VULNERABLE_ENDPOINT);
    if (input.detail === 'remediations') return listPage(client, `${cvePath}/remediations`, input, REMEDIATION);
    return VULNERABILITY(await client.get(cvePath));
  }
  if (input.detail) throw new Error('Give cveId with detail.');
  return listPage(client, base, input, VULNERABILITY, {
    score: input.score,
    remediation_status: input.remediationStatus,
    endpoint_id: input.endpointId === undefined ? undefined : idSegment(input.endpointId, 'endpointId'),
  });
}

export function getInstalledSoftware(
  client: Action1GatewayClient,
  input: PageInput & { orgId: string; endpointId?: string },
): Promise<Json> {
  const base = `/installed-software/${org(input.orgId)}/data`;
  const path = input.endpointId ? `${base}/${idSegment(input.endpointId, 'endpointId')}` : base;
  return listPage(client, path, input, INSTALLED_SOFTWARE);
}

export function listReports(client: Action1GatewayClient, input: PageInput): Promise<Json> {
  return listPage(client, '/reports/all', input, REPORT);
}

export function getReportData(client: Action1GatewayClient, input: PageInput & { orgId: string; reportId: string }): Promise<Json> {
  return listPage(client, `/reportdata/${org(input.orgId)}/${idSegment(input.reportId, 'reportId')}/data`, input, REPORT_ROW);
}

export async function setUpdateApprovals(
  client: Action1GatewayClient,
  input: { orgId: string; approvalStatus: 'Approved' | 'Declined' | 'New'; packages: Array<{ packageId: string; versionId: string }> },
): Promise<Json> {
  if (input.orgId.toLowerCase() === 'all') {
    throw new Error('Give one organization: approvals for all organizations at once are refused.');
  }
  const packages = input.packages.map(entry => ({
    packages_id: decodeURIComponent(idSegment(entry.packageId, 'packageId')),
    version_id: decodeURIComponent(idSegment(entry.versionId, 'versionId')),
  }));
  const raw = await client.post(`/updates/${org(input.orgId)}/approvals`, [{ approval_status: input.approvalStatus, packages }]);
  const details = asObject(raw)?.details;
  return {
    approvalStatus: input.approvalStatus,
    packages: Array.isArray(details)
      ? details.map(projector({ packages_id: plain, version_id: plain }))
      : packages,
  };
}

// --- Everyday IT work: automations, the software repository and deployments ---

/** The targets of an automation, as ids and types only: never filters or the names Action1 resolves them to. */
const TARGET = projector({ id: plain, type: plain });
/** An action of an automation: its name and template only. The parameters (script text included) are never returned. */
const ACTION = projector({ name: plain, template_id: plain });
const AUTOMATION = projector({
  id: plain,
  name: plain,
  status: plain,
  settings: plain,
  retry_minutes: plain,
  last_run: plain,
  next_run: plain,
  start_time: plain,
  end_time: plain,
  endpoints: listOf(TARGET),
  actions: listOf(ACTION),
});
const AUTOMATION_RESULT = projector({
  endpoint_id: plain,
  endpoint_name: plain,
  status: plain,
  start_time: plain,
  end_time: plain,
});
const REPOSITORY_VERSION = projector({
  id: plain,
  version: plain,
  release_date: plain,
  status: plain,
  platform: plain,
  architecture: plain,
});
const REPOSITORY_PACKAGE = projector({
  id: plain,
  name: plain,
  vendor: plain,
  description: plain,
  platform: plain,
  builtin: plain,
  versions: listOf(REPOSITORY_VERSION),
});

export async function listAutomations(
  client: Action1GatewayClient,
  input: PageInput & { orgId: string; kind: 'schedules' | 'instances'; automationId?: string; endpointResults?: boolean },
): Promise<Json> {
  const base = `/automations/${input.kind}/${org(input.orgId)}`;
  if (input.automationId) {
    const itemPath = `${base}/${idSegment(input.automationId, 'automationId')}`;
    if (input.endpointResults) {
      if (input.kind !== 'instances') throw new Error('endpointResults needs kind "instances".');
      return listPage(client, `${itemPath}/endpoint-results`, input, AUTOMATION_RESULT);
    }
    return AUTOMATION(await client.get(itemPath));
  }
  if (input.endpointResults) throw new Error('Give automationId with endpointResults.');
  return listPage(client, base, input, AUTOMATION);
}

export async function listSoftwareRepository(
  client: Action1GatewayClient,
  input: PageInput & { orgId: string; packageId?: string },
): Promise<Json> {
  const base = `/software-repository/${org(input.orgId)}`;
  if (input.packageId) return REPOSITORY_PACKAGE(await client.get(`${base}/${idSegment(input.packageId, 'packageId')}`));
  return listPage(client, base, input, REPOSITORY_PACKAGE);
}

export interface TargetInput {
  /** Only computers: a group can hold every computer, so it is never a target of a change here. */
  type: 'endpoint';
  id: string;
}

export interface PackageInput {
  packageId: string;
  version: string;
}

/** Most computers one run may name. */
export const MAX_TARGETS = 50;

/** One organization, never "all": a run or deployment always belongs to one organization. */
function oneOrg(orgId: string): string {
  if (orgId.trim().toLowerCase() === 'all') {
    throw new Error('Give one organization: a run for all organizations at once is refused.');
  }
  return org(orgId);
}

/**
 * The computers a run is for, named one by one, at most MAX_TARGETS. Never a group: a group can hold every computer
 * (or more than MAX_TARGETS), so naming one would get round both limits. "All" (the name Action1 gives every computer)
 * is refused as an id, so a run made here always names its computers.
 */
function targets(list: readonly TargetInput[], max = MAX_TARGETS): Array<{ id: string; type: 'Endpoint' }> {
  if (list.length === 0 || list.length > max) throw new Error(`Name between 1 and ${max} computers.`);
  const seen = new Set<string>();
  return list.map(target => {
    if ((target as { type: string }).type !== 'endpoint') {
      throw new Error('Name the computers one by one: a group is refused as a target, because it can hold every computer.');
    }
    if (target.id.trim().toLowerCase() === 'all') {
      throw new Error('Name the computers: "all" is refused as a target.');
    }
    const id = decodeURIComponent(idSegment(target.id, 'endpointId'));
    if (seen.has(id)) throw new Error('Each computer may be named once.');
    seen.add(id);
    return { id, type: 'Endpoint' };
  });
}

/**
 * The targets of an automation as an administrator set them up, held to the same rules as named targets: each a
 * computer by a valid id, at most MAX_TARGETS, none twice, and never "all". An automation set up for every computer,
 * for a group, for more than MAX_TARGETS, or with targets of another kind (filters) is not run on its own targets: the
 * computers must then be named.
 */
function ownTargets(value: unknown): Array<{ id: string; type: 'Endpoint' }> {
  const list = Array.isArray(value) ? value : [];
  const named: TargetInput[] = list.map(entry => {
    const target = asObject(entry);
    if (target?.type === 'EndpointGroup') {
      throw new Error('The automation is set up for a group, which can hold every computer; name the computers in targets.');
    }
    if (!target || target.type !== 'Endpoint' || typeof target.id !== 'string') {
      throw new Error('The automation has targets that are not computers; name them in targets.');
    }
    return { type: 'endpoint', id: target.id };
  });
  if (named.length === 0) throw new Error('The automation has no computers; name them in targets.');
  if (named.some(target => target.id.trim().toLowerCase() === 'all')) {
    throw new Error('The automation is set up for every computer; name the computers in targets.');
  }
  if (named.length > MAX_TARGETS) throw new Error(`The automation has more than ${MAX_TARGETS} targets; name them in targets.`);
  return targets(named);
}

/** Packages as Action1 takes them in a deployment: one object per package, its id mapped to the version. */
function packageMap(list: readonly PackageInput[]): Array<Record<string, string>> {
  const seen = new Set<string>();
  return list.map(entry => {
    const id = decodeURIComponent(idSegment(entry.packageId, 'packageId'));
    if (seen.has(id)) throw new Error('Each package may be named once.');
    seen.add(id);
    return { [id]: entry.version };
  });
}

/** The run Action1 started, by id, name and status only. */
const RUN = projector({ id: plain, name: plain, status: plain });

/** UTC to the minute, in the name of a run: two runs on the same day can be told apart in Action1. */
function stamp(): string {
  return new Date().toISOString().slice(0, 16).replace('T', ' ');
}

const REBOOT_NO = { auto_reboot: 'no' };
/** Action1's own text for the warning before a restart; the host may give its own (rebootMessage). */
export const DEFAULT_REBOOT_MESSAGE =
  'Your computer requires maintenance and will be rebooted. Please save all work and reboot now to avoid losing any data.';
/** Action1's own reboot settings for an update deployment that may restart: the user is warned and has four hours. */
function rebootWithWarning(message: string | undefined) {
  return { auto_reboot: 'yes', show_message: 'yes', message_text: message ?? DEFAULT_REBOOT_MESSAGE, timeout: 240 };
}

export async function deployUpdates(
  client: Action1GatewayClient,
  input: { orgId: string; targets: TargetInput[]; packages: PackageInput[]; allowReboot?: boolean },
): Promise<Json> {
  const path = `/automations/instances/${oneOrg(input.orgId)}`;
  const endpoints = targets(input.targets);
  const packages = packageMap(input.packages);
  const raw = await client.post(path, {
    name: `Deploy updates ${stamp()}`,
    retry_minutes: '1440',
    endpoints,
    actions: [
      {
        name: 'Deploy Update',
        template_id: 'deploy_update',
        params: {
          display_summary: 'Updates deployed through the gateway.',
          packages,
          update_approval: 'manual',
          scope: 'Specified',
          reboot_options: input.allowReboot ? rebootWithWarning(client.rebootMessage) : REBOOT_NO,
        },
      },
    ],
  });
  return { ...RUN(raw), targets: endpoints.length, packages: packages.length, allowReboot: input.allowReboot === true };
}

export async function deploySoftware(
  client: Action1GatewayClient,
  input: { orgId: string; targets: TargetInput[]; packages: PackageInput[] },
): Promise<Json> {
  const path = `/automations/instances/${oneOrg(input.orgId)}`;
  const endpoints = targets(input.targets);
  const packages = packageMap(input.packages);
  const raw = await client.post(path, {
    name: `Deploy software ${stamp()}`,
    retry_minutes: '1440',
    endpoints,
    actions: [
      {
        name: 'Deploy Software',
        template_id: 'deploy_package',
        params: {
          display_summary: 'Software deployed through the gateway.',
          packages,
          reboot_options: REBOOT_NO,
        },
      },
    ],
  });
  return { ...RUN(raw), targets: endpoints.length, packages: packages.length };
}

/**
 * Runs an automation an Action1 administrator has already set up, now, as a new run with the automation's own actions.
 * The actions go back to Action1 exactly as Action1 gave them and are never returned; nothing here writes a script or
 * an action. The run is for the computers and groups named in `targets`, or, without them, for the automation's own.
 */
export async function runAutomation(
  client: Action1GatewayClient,
  input: { orgId: string; automationId: string; targets?: TargetInput[] },
): Promise<Json> {
  const orgSegment = oneOrg(input.orgId);
  const chosen = input.targets === undefined ? undefined : targets(input.targets);
  const schedule = asObject(await client.get(`/automations/schedules/${orgSegment}/${idSegment(input.automationId, 'automationId')}`));
  const actions = schedule?.actions;
  if (!schedule || !Array.isArray(actions) || actions.length === 0) {
    throw new Error('The automation has no actions to run.');
  }
  const own = chosen === undefined ? ownTargets(schedule.endpoints) : [];
  const endpoints = chosen ?? own;
  const name = typeof schedule.name === 'string' && schedule.name.trim() !== '' ? schedule.name.slice(0, 150) : 'Automation';
  const retry = schedule.retry_minutes;
  const raw = await client.post(`/automations/instances/${orgSegment}`, {
    name: `${name} (run now ${stamp()})`,
    retry_minutes: typeof retry === 'string' || typeof retry === 'number' ? String(retry) : '1440',
    endpoints,
    actions,
  });
  return {
    ...RUN(raw),
    automationId: input.automationId,
    actions: actions.map(ACTION),
    ...(chosen ? { targets: chosen.length } : { targets: 'automation', automationTargets: own.length }),
  };
}

/** Empty: given as null or as an empty string. Anything else, a field left out among it, is not empty. */
function givenEmpty(record: Json, field: string): boolean {
  return Object.hasOwn(record, field) && (record[field] === null || record[field] === '');
}

/** The outcome of a delete is unknown; our own fixed note. */
export const DELETE_OUTCOME_UNKNOWN =
  'Action1 still answered for the automation after the delete, or could not be asked. Look it up with list_automations before trying again.';

/**
 * Deletes a scheduled automation that has never run. The schedule is read first: its last run and last instance must
 * both be given and empty, and its deployment statuses must be read as an empty list. Anything else, a field left out
 * among it, is refused and nothing is deleted. After the DELETE the schedule is read again: only Action1's 404 says it
 * is gone.
 */
export async function deleteAutomation(client: Action1GatewayClient, input: { orgId: string; automationId: string }): Promise<Json> {
  const orgSegment = oneOrg(input.orgId);
  const path = `/automations/schedules/${orgSegment}/${idSegment(input.automationId, 'automationId')}`;
  const schedule = asObject(await client.get(path));
  if (!schedule || schedule.id !== input.automationId) {
    throw new Error('Action1 did not answer with that automation, so nothing was deleted.');
  }
  if (!givenEmpty(schedule, 'last_run') || !givenEmpty(schedule, 'last_instance')) {
    throw new Error('Refused: the automation has run, or Action1 does not say that it never ran, so it has history. Nothing was deleted.');
  }
  const statuses = await client.get(`${path}/deployment-statuses`);
  const list = Array.isArray(statuses) ? statuses : asObject(statuses)?.items;
  if (!Array.isArray(list)) throw new Error('Action1 did not give the deployment statuses as a list, so nothing was deleted.');
  if (list.length > 0) {
    throw new Error('Refused: the automation has deployment statuses, so it has history in Action1. Nothing was deleted.');
  }
  await client.delete(path);
  try {
    await client.get(path);
  } catch (error) {
    if (error instanceof Action1GatewayHttpError && error.status === 404) {
      return { deleted: true, automationId: input.automationId };
    }
    return { deleted: 'unknown', automationId: input.automationId, note: DELETE_OUTCOME_UNKNOWN };
  }
  return { deleted: 'unknown', automationId: input.automationId, note: DELETE_OUTCOME_UNKNOWN };
}

// --- Uninstalling a program from named computers ---

export interface ProgramInput {
  /** The name exactly as Action1 lists it in the installed software of the computers. */
  name: string;
  /** The version exactly as Action1 lists it; without it, the one version installed on every named computer. */
  version?: string;
}

/** Most computers one uninstall may name: each is read before anything is sent. */
export const MAX_UNINSTALL_TARGETS = 10;
const INSTALLED_PAGE = 100;
/** Most pages of installed software read per computer (2,000 rows); a computer with more is refused. */
const MAX_INSTALLED_PAGES = 20;
/** The install types Action1 can uninstall by name (its AutoUninstallPackage). */
const UNINSTALL_TYPES: ReadonlySet<string> = new Set(['exe', 'msi', 'msix']);

/** Control characters, and the wildcards a name or version must never carry. */
const CONTROL = /[\u0000-\u001f\u007f]/;

function programName(value: string): string {
  const name = value.trim();
  if (name === '' || CONTROL.test(name) || /[*?]/.test(name)) {
    throw new Error('Refused: name one program exactly as Action1 lists it, without wildcards. Nothing was sent.');
  }
  return name;
}

/** One exact version: never a wildcard or a range ("*", "< x.y"), which Action1 would read as many versions. */
function exactVersion(value: string): string {
  const version = value.trim();
  if (version === '' || CONTROL.test(version) || version.includes('*') || /^[<>=]/.test(version)) {
    throw new Error('Refused: give one exact version as Action1 lists it, never a wildcard or a range. Nothing was sent.');
  }
  return version;
}

/** Every installed-software row of one computer that Action1 finds with the program name. */
async function installedRows(client: Action1GatewayClient, orgSegment: string, endpointId: string, name: string): Promise<Json[]> {
  const path = `/installed-software/${orgSegment}/data/${idSegment(endpointId, 'endpointId')}`;
  const rows: Json[] = [];
  let from = 0;
  for (let read = 0; read < MAX_INSTALLED_PAGES; read += 1) {
    const raw = asObject(await client.get(path, { limit: INSTALLED_PAGE, from, filter: name }));
    const items = raw?.items;
    if (!Array.isArray(items)) {
      throw new Error('Action1 did not give the installed software of a computer as a list, so nothing was sent.');
    }
    for (const item of items) {
      const row = asObject(item);
      if (row) rows.push(row);
    }
    from += items.length;
    const total = Number(raw?.total_items);
    const more = Number.isFinite(total) ? from < total : items.length === INSTALLED_PAGE;
    if (items.length === 0 || !more) return rows;
  }
  throw new Error('A computer lists too much installed software under that name to check it, so nothing was sent.');
}

interface Found {
  version: string;
  installType: string;
}

/**
 * The program as it is installed on one computer: the rows whose name (and version, when given) equal the input
 * exactly. Refused, with nothing sent, when there is none, when it is installed in more than one version and no version
 * was given, or when Action1 does not say it can uninstall it (Windows, an exe, msi or msix install, auto-uninstall
 * "yes").
 */
function foundOn(rows: readonly Json[], endpointId: string, program: { name: string; version?: string }): Found {
  const matches = rows
    .map(row => asObject(row.fields) ?? {})
    .filter(fields => fields.Name === program.name && (program.version === undefined || fields.Version === program.version));
  if (matches.length === 0) {
    throw new Error(
      `Refused: ${program.version === undefined ? 'the program' : 'that version of the program'} is not installed on computer ${endpointId} as Action1 lists it. Nothing was sent.`,
    );
  }
  const versions = new Set(matches.map(fields => fields.Version));
  if (versions.size > 1) {
    throw new Error(`Refused: the program is installed in more than one version on computer ${endpointId}; give the version. Nothing was sent.`);
  }
  const types = new Set(matches.map(fields => fields['Install Type']));
  const [fields] = matches;
  const installType = fields!['Install Type'];
  const version = fields!.Version;
  if (
    types.size !== 1 ||
    typeof installType !== 'string' ||
    !UNINSTALL_TYPES.has(installType) ||
    !matches.every(entry => entry._AutoUninstall === 'yes' && entry.Platform === 'Windows') ||
    typeof version !== 'string'
  ) {
    throw new Error(
      `Refused: Action1 does not say it can uninstall the program on computer ${endpointId} (a Windows exe, msi or msix install with auto-uninstall). Nothing was sent.`,
    );
  }
  return { version: exactVersion(version), installType };
}

/** What happened on one computer, as our own fixed outcome and text, from the status Action1 gives. */
export const UNINSTALL_OUTCOMES = {
  Pending: ['queued', 'Action1 has queued the uninstall; the computer has not started it yet (it may be offline).'],
  Running: ['running', 'The computer is uninstalling the program now; it is not finished.'],
  Success: ['succeeded', 'Action1 reports that the uninstall finished successfully on this computer.'],
  Error: ['failed', 'Action1 reports that the uninstall failed on this computer; the program may still be installed.'],
  Stopped: ['failed', 'Action1 stopped the run before it finished on this computer; the program may still be installed.'],
  Warning: ['unknown', 'Action1 finished with a warning on this computer; check get_installed_software before saying the program is gone.'],
} as const satisfies Record<string, readonly [string, string]>;
export const UNINSTALL_STATUS_UNKNOWN =
  'Action1 gave no status for this computer yet. Look the run up with list_automations (kind=instances, endpointResults) before saying the program is gone.';

/** The outcome on each named computer, read from the run's endpoint results; unknown wherever they say nothing. */
async function outcomes(
  client: Action1GatewayClient,
  orgSegment: string,
  runId: unknown,
  endpoints: ReadonlyArray<{ id: string }>,
): Promise<Json[]> {
  const unknown = endpoints.map(endpoint => ({ endpointId: endpoint.id, outcome: 'unknown', note: UNINSTALL_STATUS_UNKNOWN }));
  if (typeof runId !== 'string') return unknown;
  let items: unknown;
  try {
    // An id that is not an Action1 id is refused by idSegment, and the outcome stays unknown.
    items = asObject(
      await client.get(`/automations/instances/${orgSegment}/${idSegment(runId, 'runId')}/endpoint-results`, { limit: INSTALLED_PAGE, from: 0 }),
    )?.items;
  } catch {
    return unknown;
  }
  if (!Array.isArray(items)) return unknown;
  const byEndpoint = new Map<string, unknown>();
  for (const item of items) {
    const row = asObject(item);
    const endpointId = typeof row?.endpoint_id === 'string' ? row.endpoint_id : typeof row?.id === 'string' ? row.id : undefined;
    if (endpointId !== undefined && !byEndpoint.has(endpointId)) byEndpoint.set(endpointId, row?.status);
  }
  return endpoints.map(endpoint => {
    const status = byEndpoint.get(endpoint.id);
    const known = typeof status === 'string' && Object.hasOwn(UNINSTALL_OUTCOMES, status)
      ? UNINSTALL_OUTCOMES[status as keyof typeof UNINSTALL_OUTCOMES]
      : undefined;
    return known
      ? { endpointId: endpoint.id, outcome: known[0], note: known[1] }
      : { endpointId: endpoint.id, outcome: 'unknown', note: UNINSTALL_STATUS_UNKNOWN };
  });
}

/**
 * Uninstalls one program from named computers, as an Action1 run with its Uninstall Software action (template
 * `uninstall_program`) and no restart. First the installed software of every named computer is read: the program must
 * be installed there under exactly that name (and version), in one version, the same on every computer, and Action1
 * must say it can uninstall it. Otherwise nothing is sent. Action1 gets the program by name, install type and one exact
 * version, never a wildcard or a range. After the run is started, its endpoint results are read once, and the answer
 * gives each computer's outcome as Action1 states it: queued, running, succeeded, failed or unknown.
 */
export async function uninstallSoftware(
  client: Action1GatewayClient,
  input: { orgId: string; targets: TargetInput[]; program: ProgramInput },
): Promise<Json> {
  const orgSegment = oneOrg(input.orgId);
  const endpoints = targets(input.targets, MAX_UNINSTALL_TARGETS);
  const name = programName(input.program.name);
  const asked = input.program.version === undefined ? undefined : exactVersion(input.program.version);
  const found: Found[] = [];
  for (const endpoint of endpoints) {
    const rows = await installedRows(client, orgSegment, endpoint.id, name);
    found.push(foundOn(rows, endpoint.id, asked === undefined ? { name } : { name, version: asked }));
  }
  const [first] = found;
  if (found.some(entry => entry.version !== first!.version)) {
    throw new Error('Refused: the computers have different versions of the program; give the version, or name the computers one version at a time. Nothing was sent.');
  }
  if (found.some(entry => entry.installType !== first!.installType)) {
    throw new Error('Refused: the program is installed in different ways on the computers; name them one kind at a time. Nothing was sent.');
  }
  const raw = await client.post(`/automations/instances/${orgSegment}`, {
    name: `Uninstall software ${stamp()}`,
    retry_minutes: '1440',
    endpoints,
    actions: [
      {
        name: 'Uninstall Software',
        template_id: 'uninstall_program',
        params: {
          display_summary: 'Software uninstalled through the gateway.',
          packages: [{ [`name:${name}.${first!.installType}`]: first!.version }],
          reboot_options: REBOOT_NO,
        },
      },
    ],
  });
  const run = RUN(raw);
  return {
    runId: run.id ?? null,
    program: { name, version: first!.version, installType: first!.installType },
    computers: await outcomes(client, orgSegment, run.id, endpoints),
  };
}

/** Most computers missing_updates_overview reads (10 pages of 100); with more, the answer says complete: false. */
export const OVERVIEW_MAX_ENDPOINTS = 1_000;
/** A computer not seen for this many days is stale: its counts may be out of date. */
export const STALE_DAYS = 30;

const ONLINE_CODES = ['SUCCESS', 'WARNING', 'ERROR'] as const;
const CONNECTION_CODES = ['Connected', 'Disconnected', 'Pending Uninstall'] as const;
type OnlineCode = (typeof ONLINE_CODES)[number];
type ConnectionCode = (typeof CONNECTION_CODES)[number];

/** One computer in missing_updates_overview, in the fixed form of its outputSchema (src/gateway/tools.ts). */
export interface UpdateOverviewRow {
  id: string | null;
  name: string;
  organizationId: string | null;
  os: string | null;
  user: string | null;
  connection: ConnectionCode | null;
  onlineStatus: OnlineCode | null;
  lastSeen: string | null;
  stale: boolean;
  updateStatus: OnlineCode | null;
  missingUpdates: number | null;
  missingCritical: number | null;
  missingOther: number | null;
  rebootRequired: boolean | null;
  vulnerabilities: number | null;
  vulnerabilitiesCritical: number | null;
  vulnerabilitiesOther: number | null;
}

function code<T extends string>(codes: readonly T[], value: unknown): T | null {
  return typeof value === 'string' && (codes as readonly string[]).includes(value) ? (value as T) : null;
}

function textOrNull(value: unknown): string | null {
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : null;
}

/** A count Action1 gives as a whole number (or a numeric text); null otherwise. */
function count(value: unknown): number | null {
  const number = typeof value === 'string' && /^\d{1,9}$/.test(value.trim()) ? Number(value.trim()) : value;
  return typeof number === 'number' && Number.isInteger(number) && number >= 0 ? number : null;
}

function yesNo(value: unknown): boolean | null {
  if (typeof value === 'boolean') return value;
  if (value === 'Yes') return true;
  if (value === 'No') return false;
  return null;
}

const ACTION1_TIME = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?$/;

/**
 * Action1's time (`2026-11-20 08:00:00`, in UTC) as ISO 8601 in UTC (`2026-11-20T08:00:00Z`); a time with another
 * offset is turned into UTC. Null for anything else.
 */
export function isoTime(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const match = ACTION1_TIME.exec(value.trim());
  if (!match) return null;
  const zone = match[3] === undefined ? 'Z' : match[3] === 'Z' ? 'Z' : match[3].replace(/^([+-]\d{2}):?(\d{2})$/, '$1:$2');
  const time = Date.parse(`${match[1]}T${match[2]}${zone}`);
  // Date.parse rolls an impossible day over (Feb 30 is Mar 2): only a date that stays the same is a date.
  const day = Date.parse(`${match[1]}T00:00:00Z`);
  if (Number.isNaN(time) || Number.isNaN(day) || new Date(day).toISOString().slice(0, 10) !== match[1]) return null;
  return new Date(time).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function overviewRow(raw: unknown, now: number): UpdateOverviewRow {
  const source = asObject(raw) ?? {};
  const missing = asObject(source.missing_updates) ?? {};
  const vulnerable = asObject(source.vulnerabilities) ?? {};
  const missingCritical = count(missing.critical);
  const missingOther = count(missing.other);
  const vulnerabilitiesCritical = count(vulnerable.critical);
  const vulnerabilitiesOther = count(vulnerable.other);
  const lastSeen = isoTime(source.last_seen);
  const id = textOrNull(source.id);
  const user = safe(source.user);
  return {
    id,
    name: textOrNull(source.name) ?? textOrNull(source.device_name) ?? id ?? '',
    organizationId: textOrNull(source.organization_id),
    os: textOrNull(source.OS),
    user: typeof user === 'string' && user.trim() !== '' ? user.trim() : null,
    connection: code(CONNECTION_CODES, source.status),
    onlineStatus: code(ONLINE_CODES, source.online_status),
    lastSeen,
    stale: lastSeen !== null && now - Date.parse(lastSeen) > STALE_DAYS * 86_400_000,
    updateStatus: code(ONLINE_CODES, source.update_status),
    // A total only when Action1 gave both counts: a missing count is not a zero.
    missingUpdates: missingCritical === null || missingOther === null ? null : missingCritical + missingOther,
    missingCritical,
    missingOther,
    rebootRequired: yesNo(source.reboot_required),
    vulnerabilities: vulnerabilitiesCritical === null || vulnerabilitiesOther === null ? null : vulnerabilitiesCritical + vulnerabilitiesOther,
    vulnerabilitiesCritical,
    vulnerabilitiesOther,
  };
}

/** Critical updates missing: by the count or by the update status (ERROR), whichever says so. */
function missesCritical(row: UpdateOverviewRow): boolean {
  return (row.missingCritical ?? 0) > 0 || row.updateStatus === 'ERROR';
}

/** Updates missing: by either count or by the update status (ERROR or WARNING), whichever says so. */
function missesUpdates(row: UpdateOverviewRow): boolean {
  return missesCritical(row) || (row.missingOther ?? 0) > 0 || row.updateStatus === 'WARNING';
}

/**
 * Critical updates missing first (by count or status), then most critical updates, then most updates, then most
 * critical vulnerabilities, then by name.
 */
function byUrgency(a: UpdateOverviewRow, b: UpdateOverviewRow): number {
  return (
    Number(missesCritical(b)) - Number(missesCritical(a)) ||
    (b.missingCritical ?? 0) - (a.missingCritical ?? 0) ||
    (b.missingUpdates ?? 0) - (a.missingUpdates ?? 0) ||
    (b.vulnerabilitiesCritical ?? 0) - (a.vulnerabilitiesCritical ?? 0) ||
    a.name.localeCompare(b.name, 'en')
  );
}

/**
 * Every computer of the organization (up to OVERVIEW_MAX_ENDPOINTS), counted, and the ones that miss updates or have
 * not been seen for STALE_DAYS, most urgent first. Nothing is kept between calls.
 */
export async function missingUpdatesOverview(
  client: Action1GatewayClient,
  input: { orgId: string; limit?: number },
): Promise<Json> {
  const path = `/endpoints/managed/${org(input.orgId)}`;
  const now = Date.now();
  const rows: UpdateOverviewRow[] = [];
  let complete = true;
  for (let from = 0; ; ) {
    let raw: unknown;
    try {
      raw = await client.get(path, { limit: GATEWAY_MAX_LIMIT, from });
    } catch (error) {
      // The first page is the answer: without it there is nothing to count. A later page that fails leaves it incomplete.
      if (from === 0) throw error;
      complete = false;
      break;
    }
    const result = (asObject(raw) ?? {}) as ResultPage;
    if (!Array.isArray(result.items)) {
      // A page that is not a list of computers: what was read is counted, and the answer says it is not complete.
      complete = false;
      break;
    }
    const items: unknown[] = result.items;
    for (const item of items) {
      // An entry that is not a computer is not counted, and the answer says it is not complete.
      if (asObject(item)) rows.push(overviewRow(item, now));
      else complete = false;
    }
    from += items.length;
    const total = count(result.total_items);
    const more = total !== null ? from < total : items.length === GATEWAY_MAX_LIMIT;
    if (!more || items.length === 0) {
      if (more) complete = false;
      break;
    }
    if (from >= OVERVIEW_MAX_ENDPOINTS) {
      complete = false;
      break;
    }
  }
  const shown = rows.filter(row => missesUpdates(row) || row.stale).sort(byUrgency);
  const sum = (pick: (row: UpdateOverviewRow) => number | null) => rows.reduce((total, row) => total + (pick(row) ?? 0), 0);
  return {
    organizationId: input.orgId,
    readAt: new Date(now).toISOString().replace(/\.\d{3}Z$/, 'Z'),
    complete,
    totals: {
      endpoints: rows.length,
      withMissingUpdates: rows.filter(missesUpdates).length,
      withMissingCritical: rows.filter(missesCritical).length,
      offline: rows.filter(row => row.onlineStatus === 'ERROR' || row.connection === 'Disconnected').length,
      stale: rows.filter(row => row.stale).length,
      rebootRequired: rows.filter(row => row.rebootRequired === true).length,
      missingUpdates: sum(row => row.missingCritical) + sum(row => row.missingOther),
      missingCritical: sum(row => row.missingCritical),
      vulnerabilities: sum(row => row.vulnerabilitiesCritical) + sum(row => row.vulnerabilitiesOther),
      vulnerabilitiesCritical: sum(row => row.vulnerabilitiesCritical),
    },
    rowsTotal: shown.length,
    rows: shown.slice(0, input.limit ?? 25),
  };
}
