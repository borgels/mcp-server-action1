import { describe, expect, it, vi } from 'vitest';
import { createAction1Gateway, type GatewayJsonObject } from '../src/gateway.js';
import { UNINSTALL_OUTCOMES, UNINSTALL_STATUS_UNKNOWN } from '../src/gateway/ops.js';

const CLIENT_ID = 'test-client-0001@action1.com';
const SECRET = 'qqqqwwwwzzzzxxxx1';
const ACCESS_TOKEN = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiJ0ZXN0In0', 'c2lnbmF0dXJlLXBhcnQ'].join('.');

type Fields = Record<string, unknown>;

/** An installed-software row as Action1 gives it for one computer. */
function row(fields: Fields = {}) {
  return {
    id: 'row-1',
    type: 'ReportRow',
    fields: { Name: 'Example Viewer', Version: '3.1.0', Platform: 'Windows', 'Install Type': 'msi', _AutoUninstall: 'yes', ...fields },
  };
}

function json(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), { status, headers: { 'content-type': 'application/json' } });
}

/** Action1 with each named computer's installed software, and the run's endpoint results. */
function action1(
  installed: Record<string, unknown[]> = { 'ep-1': [row()] },
  results: unknown = { total_items: 1, items: [{ endpoint_id: 'ep-1', status: 'Pending' }] },
  overrides: Record<string, () => Response> = {},
) {
  return vi.fn<typeof fetch>(async (url, init) => {
    const parsed = new URL(String(url));
    const path = parsed.pathname.replace(/^\/api\/3\.0/, '');
    const key = `${init?.method ?? 'GET'} ${path}`;
    if (overrides[key]) return overrides[key]();
    if (key === 'POST /oauth2/token') return json({ access_token: ACCESS_TOKEN, expires_in: 3600 });
    const software = /^GET \/installed-software\/org-1\/data\/([^/]+)$/.exec(key);
    if (software) {
      const rows = installed[decodeURIComponent(software[1]!)];
      return rows ? json({ total_items: rows.length, items: rows }) : json({}, 404);
    }
    if (key === 'POST /automations/instances/org-1') return json({ id: 'run-9', name: 'started', status: 'Running' });
    if (key === 'GET /automations/instances/org-1/run-9/endpoint-results') return json(results);
    return json({}, 404);
  });
}

function gateway(fetchImpl: typeof fetch, enableWrites = true) {
  return createAction1Gateway({ clientId: CLIENT_ID, clientSecret: SECRET, region: 'eu', fetchImpl, policy: { enableWrites } });
}

function posted(fetchImpl: ReturnType<typeof action1>): Array<Record<string, any>> {
  return fetchImpl.mock.calls
    .filter(([url, init]) => init?.method === 'POST' && !String(url).endsWith('/oauth2/token'))
    .map(([, init]) => JSON.parse(String(init?.body)) as Record<string, any>);
}

const ONE = [{ type: 'endpoint', id: 'ep-1' }];
const call = (input: Partial<GatewayJsonObject> = {}): GatewayJsonObject => ({
  orgId: 'org-1',
  targets: ONE,
  program: { name: 'Example Viewer' },
  ...input,
}) as GatewayJsonObject;

describe('Action1 gateway uninstall_software', () => {
  it('uninstalls the program by name, install type and its one exact version, without a restart, on the named computers only', async () => {
    const fetchImpl = action1();
    const result = await gateway(fetchImpl).callTool('uninstall_software', call());
    expect(result.isError).toBeUndefined();
    const [body] = posted(fetchImpl);
    expect(body!.endpoints).toEqual([{ id: 'ep-1', type: 'Endpoint' }]);
    expect(body!.actions).toEqual([
      {
        name: 'Uninstall Software',
        template_id: 'uninstall_program',
        params: {
          display_summary: 'Software uninstalled through the gateway.',
          packages: [{ 'name:Example Viewer.msi': '3.1.0' }],
          reboot_options: { auto_reboot: 'no' },
        },
      },
    ]);
    expect(body!.name).toMatch(/^Uninstall software \d{4}-\d{2}-\d{2} \d{2}:\d{2}$/);
    expect(result.structuredContent).toEqual({
      runId: 'run-9',
      program: { name: 'Example Viewer', version: '3.1.0', installType: 'msi' },
      computers: [{ endpointId: 'ep-1', outcome: 'queued', note: UNINSTALL_OUTCOMES.Pending[1] }],
    });
    // The installed software was read for the computer, filtered by the name, before the run was started.
    const order = fetchImpl.mock.calls.map(([url, init]) => `${init?.method ?? 'GET'} ${new URL(String(url)).pathname}`);
    expect(order.findIndex(entry => entry.includes('/installed-software/org-1/data/ep-1'))).toBeLessThan(order.findIndex(entry => entry.startsWith('POST /api/3.0/automations')));
    const read = fetchImpl.mock.calls.find(([url]) => String(url).includes('/installed-software/'))!;
    expect(new URL(String(read[0])).searchParams.get('filter')).toBe('Example Viewer');
  });

  it('takes the version given, and picks the matching row when more than one version is installed', async () => {
    const fetchImpl = action1({ 'ep-1': [row({ Version: '3.0.0' }), row({ Version: '3.1.0' })] });
    const result = await gateway(fetchImpl).callTool('uninstall_software', call({ program: { name: 'Example Viewer', version: '3.0.0' } }));
    expect(result.isError).toBeUndefined();
    expect(posted(fetchImpl)[0]!.actions[0].params.packages).toEqual([{ 'name:Example Viewer.msi': '3.0.0' }]);
  });

  it('reads further pages of installed software until the program is found', async () => {
    const filler = Array.from({ length: 100 }, (_, i) => row({ Name: `Example Viewer Plugin ${i}` }));
    let pageRead = 0;
    const fetchImpl = action1({}, undefined, {
      'GET /installed-software/org-1/data/ep-1': () => {
        pageRead += 1;
        return pageRead === 1 ? json({ total_items: 101, items: filler }) : json({ total_items: 101, items: [row()] });
      },
    });
    const result = await gateway(fetchImpl).callTool('uninstall_software', call());
    expect(result.isError).toBeUndefined();
    expect(pageRead).toBe(2);
  });

  it('refuses, sending nothing, when the program is not installed as Action1 lists it, or cannot be uninstalled by Action1', async () => {
    const cases: Array<[string, Record<string, unknown[]>, GatewayJsonObject, RegExp]> = [
      ['not installed', { 'ep-1': [row({ Name: 'Other Program' })] }, call(), /not installed on computer ep-1/],
      ['nothing at all', { 'ep-1': [] }, call(), /not installed/],
      ['a name that only contains it', { 'ep-1': [row({ Name: 'Example Viewer Pro' })] }, call(), /not installed/],
      ['another case', { 'ep-1': [row({ Name: 'example viewer' })] }, call(), /not installed/],
      ['another version', { 'ep-1': [row()] }, call({ program: { name: 'Example Viewer', version: '2.0' } }), /that version of the program is not installed/],
      ['two versions, none given', { 'ep-1': [row({ Version: '3.0.0' }), row()] }, call(), /more than one version/],
      ['auto-uninstall no', { 'ep-1': [row({ _AutoUninstall: 'no' })] }, call(), /does not say it can uninstall/],
      ['auto-uninstall left out', { 'ep-1': [row({ _AutoUninstall: undefined })] }, call(), /does not say it can uninstall/],
      ['not Windows', { 'ep-1': [row({ Platform: 'Mac' })] }, call(), /does not say it can uninstall/],
      ['install type left out', { 'ep-1': [row({ 'Install Type': undefined })] }, call(), /does not say it can uninstall/],
      ['another install type', { 'ep-1': [row({ 'Install Type': 'pkg' })] }, call(), /does not say it can uninstall/],
      ['a range as installed version', { 'ep-1': [row({ Version: '< 4.0' })] }, call(), /exact version/],
      [
        'different versions on two computers',
        { 'ep-1': [row()], 'ep-2': [row({ Version: '3.0.0' })] },
        call({ targets: [{ type: 'endpoint', id: 'ep-1' }, { type: 'endpoint', id: 'ep-2' }] }),
        /different versions/,
      ],
      [
        'installed differently on two computers',
        { 'ep-1': [row()], 'ep-2': [row({ 'Install Type': 'exe' })] },
        call({ targets: [{ type: 'endpoint', id: 'ep-1' }, { type: 'endpoint', id: 'ep-2' }] }),
        /different ways/,
      ],
      [
        'missing on the second computer',
        { 'ep-1': [row()], 'ep-2': [] },
        call({ targets: [{ type: 'endpoint', id: 'ep-1' }, { type: 'endpoint', id: 'ep-2' }] }),
        /not installed on computer ep-2/,
      ],
    ];
    for (const [what, installed, input, message] of cases) {
      const fetchImpl = action1(installed);
      const result = await gateway(fetchImpl).callTool('uninstall_software', input);
      expect(result.isError, what).toBe(true);
      const text = result.content[0]!.text;
      expect(text, what).toMatch(message);
      expect(text, what).toMatch(/Nothing was sent\.$/);
      expect(posted(fetchImpl), what).toEqual([]);
    }
  });

  it('refuses wildcards, ranges, blank names, groups, "all", duplicates and too many computers before anything is read or sent', async () => {
    const refused: GatewayJsonObject[] = [
      call({ program: { name: '*' } }),
      call({ program: { name: 'Example*' } }),
      call({ program: { name: 'Example?Viewer' } }),
      call({ program: { name: '   ' } }),
      call({ program: { name: '' } }),
      call({ program: { name: 'Example Viewer', version: '*' } }),
      call({ program: { name: 'Example Viewer', version: '< 4.0' } }),
      call({ program: { name: 'Example Viewer', version: '>3' } }),
      call({ program: { name: 'Example Viewer', extra: 'x' } }),
      call({ program: { name: `Example${String.fromCharCode(10)}Viewer` } }),
      call({ targets: [{ type: 'group', id: 'g-everyone' }] }),
      call({ targets: [{ type: 'endpoint', id: 'ep-1' }, { type: 'group', id: 'g-everyone' }] }),
      call({ targets: [{ type: 'endpoint', id: 'all' }] }),
      call({ targets: [{ type: 'endpoint', id: 'ep-1' }, { type: 'endpoint', id: 'ep-1' }] }),
      call({ targets: [] }),
      call({ targets: Array.from({ length: 11 }, (_, i) => ({ type: 'endpoint', id: `ep-${i}` })) }),
      call({ targets: [{ type: 'endpoint', id: '../x' }] }),
      call({ orgId: 'all' }),
    ];
    const fetchImpl = action1();
    const g = gateway(fetchImpl);
    for (const input of refused) {
      expect((await g.callTool('uninstall_software', input)).isError, JSON.stringify(input).slice(0, 120)).toBe(true);
    }
    expect(fetchImpl.mock.calls.filter(([url]) => !String(url).endsWith('/oauth2/token'))).toEqual([]);
  });

  it('refuses, sending nothing, when Action1 does not give the installed software as a list, or cannot be read', async () => {
    for (const answer of [() => json({ total_items: 1 }), () => json([row()]), () => json({}, 500)]) {
      const fetchImpl = action1({}, undefined, { 'GET /installed-software/org-1/data/ep-1': answer });
      const result = await gateway(fetchImpl).callTool('uninstall_software', call());
      expect(result.isError).toBe(true);
      expect(posted(fetchImpl)).toEqual([]);
    }
  });

  it('reports each computer as Action1 states it, and never as uninstalled without Success', async () => {
    const statuses = ['Pending', 'Running', 'Success', 'Error', 'Stopped', 'Warning'] as const;
    const expected = { Pending: 'queued', Running: 'running', Success: 'succeeded', Error: 'failed', Stopped: 'failed', Warning: 'unknown' };
    for (const status of statuses) {
      const fetchImpl = action1({ 'ep-1': [row()] }, { total_items: 1, items: [{ endpoint_id: 'ep-1', status, description: 'vendor text' }] });
      const result = await gateway(fetchImpl).callTool('uninstall_software', call());
      expect(result.isError).toBeUndefined();
      const [computer] = (result.structuredContent as { computers: Array<Record<string, string>> }).computers;
      expect(computer).toEqual({ endpointId: 'ep-1', outcome: expected[status], note: UNINSTALL_OUTCOMES[status][1] });
      expect(JSON.stringify(result)).not.toContain('vendor text');
    }
  });

  it('says unknown, with our own text, when the results say nothing of a computer, are not a list or cannot be read', async () => {
    const two = [{ type: 'endpoint', id: 'ep-1' }, { type: 'endpoint', id: 'ep-2' }];
    const installed = { 'ep-1': [row()], 'ep-2': [row()] };
    // Results keyed by id instead of endpoint_id are read too; an unknown status is unknown.
    const partial = action1(installed, { items: [{ id: 'ep-1', status: 'Success' }, { endpoint_id: 'ep-2', status: 'Exploded' }] });
    const first = await gateway(partial).callTool('uninstall_software', call({ targets: two }));
    expect((first.structuredContent as any).computers).toEqual([
      { endpointId: 'ep-1', outcome: 'succeeded', note: UNINSTALL_OUTCOMES.Success[1] },
      { endpointId: 'ep-2', outcome: 'unknown', note: UNINSTALL_STATUS_UNKNOWN },
    ]);
    for (const fetchImpl of [
      action1(installed, { items: [] }),
      action1(installed, { total_items: 3 }),
      action1(installed, undefined, { 'GET /automations/instances/org-1/run-9/endpoint-results': () => json({}, 500) }),
      action1(installed, undefined, { 'POST /automations/instances/org-1': () => json({ status: 'Running' }) }),
      action1(installed, undefined, { 'POST /automations/instances/org-1': () => json({ id: '../run' }) }),
    ]) {
      const result = await gateway(fetchImpl).callTool('uninstall_software', call({ targets: two }));
      // The run was sent: the answer says so, with each computer unknown, and is not an error.
      expect(result.isError).toBeUndefined();
      expect(posted(fetchImpl)).toHaveLength(1);
      expect((result.structuredContent as any).computers).toEqual([
        { endpointId: 'ep-1', outcome: 'unknown', note: UNINSTALL_STATUS_UNKNOWN },
        { endpointId: 'ep-2', outcome: 'unknown', note: UNINSTALL_STATUS_UNKNOWN },
      ]);
    }
  });

  it('runs nothing unless the host enables writes', async () => {
    const fetchImpl = action1();
    const result = await gateway(fetchImpl, false).callTool('uninstall_software', call());
    expect(result.isError).toBe(true);
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it('writes audit records without the program name', async () => {
    const records: Array<Record<string, unknown>> = [];
    const fetchImpl = action1();
    const g = createAction1Gateway({
      clientId: CLIENT_ID,
      clientSecret: SECRET,
      region: 'eu',
      fetchImpl,
      policy: { enableWrites: true, audit: record => void records.push({ ...record }) },
    });
    await g.callTool('uninstall_software', call());
    expect(records.map(record => record.action)).toEqual(['start', 'finish']);
    expect(JSON.stringify(records)).not.toContain('Example Viewer');
  });
});
