import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { action1GatewayTools, action1ToolCatalog, createAction1Gateway } from '../src/gateway.js';
import { isoTime } from '../src/gateway/ops.js';
import { MISSING_UPDATES_OVERVIEW_OUTPUT } from '../src/gateway/tools.js';

const CLIENT_ID = 'test-client-0001@action1.com';
const SECRET = 'qqqqwwwwzzzzxxxx1';
const ACCESS_TOKEN = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiJ0ZXN0In0', 'c2lnbmF0dXJlLXBhcnQ'].join('.');

function json(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), { status, headers: { 'content-type': 'application/json' } });
}

/** A made-up computer as Action1 lists it. */
function endpoint(n: number, extra: Record<string, unknown> = {}) {
  return {
    id: `ep-${n}`,
    name: `PC-${String(n).padStart(3, '0')}`,
    device_name: `PC-${n}`,
    address: '10.0.0.1',
    MAC: '00:11:22:33:44:55',
    serial: 'SN-1',
    OS: 'Windows 11 (24H2)',
    status: 'Connected',
    online_status: 'SUCCESS',
    update_status: 'SUCCESS',
    reboot_required: 'No',
    missing_updates: { critical: 0, other: 0 },
    vulnerabilities: { critical: 0, other: 0 },
    user: 'user1',
    organization_id: 'org-1',
    last_seen: '2026-12-13 08:00:00',
    ...extra,
  };
}

/** Action1 answering list pages of `all`, 100 at a time; `failAt` answers that offset with a 500. */
function action1(all: unknown[], failAt?: number) {
  return vi.fn<typeof fetch>(async (url, init) => {
    const parsed = new URL(String(url));
    const path = parsed.pathname.replace(/^\/api\/3\.0/, '');
    if (`${init?.method ?? 'GET'} ${path}` === 'POST /oauth2/token') return json({ access_token: ACCESS_TOKEN, expires_in: 3600 });
    if (path === '/endpoints/managed/org-1') {
      const from = Number(parsed.searchParams.get('from'));
      const limit = Number(parsed.searchParams.get('limit'));
      if (from === failAt) return json({ developer_message: 'broken' }, 500);
      return json({ total_items: all.length, items: all.slice(from, from + limit) });
    }
    return json({}, 404);
  });
}

function gateway(fetchImpl: typeof fetch) {
  return createAction1Gateway({ clientId: CLIENT_ID, clientSecret: SECRET, region: 'eu', fetchImpl });
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(new Date('2026-12-14T09:00:00Z'));
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('missing_updates_overview', () => {
  it('is in the catalog with an outputSchema, as the only tool with one', () => {
    const entry = action1ToolCatalog.find(tool => tool.name === 'missing_updates_overview')!;
    expect(entry.riskLevel).toBe('read');
    expect(entry.enabledByDefault).toBe(true);
    expect(entry.upstream).toEqual([
      { method: 'POST', path: '/oauth2/token' },
      { method: 'GET', path: '/endpoints/managed/{orgId}' },
    ]);
    expect(entry.outputSchema?.type).toBe('object');
    expect(entry.outputSchema?.additionalProperties).toBe(false);
    expect(JSON.stringify(entry.outputSchema)).not.toMatch(/"format"|\$schema/);
    expect(action1GatewayTools.find(tool => tool.name === 'missing_updates_overview')?.outputSchema).toEqual(entry.outputSchema);
    expect(action1ToolCatalog.filter(tool => tool.outputSchema).map(tool => tool.name)).toEqual(['missing_updates_overview']);
  });

  it('reads every page, counts all computers and lists the most urgent first', async () => {
    const all: unknown[] = Array.from({ length: 150 }, (_, i) => endpoint(i + 1));
    all[4] = endpoint(5, { update_status: 'WARNING', missing_updates: { critical: 0, other: 7 }, reboot_required: 'Yes' });
    all[119] = endpoint(120, {
      update_status: 'ERROR',
      missing_updates: { critical: 3, other: 2 },
      vulnerabilities: { critical: 2, other: 4 },
      online_status: 'ERROR',
      status: 'Disconnected',
      last_seen: '2026-10-01 07:30:00',
      user: 'someone@example.com',
    });
    all[9] = endpoint(10, { update_status: 'ERROR', missing_updates: { critical: 3, other: 0 } });
    // No counts from Action1, only the status.
    all[20] = { id: 'ep-21', name: 'PC-021', update_status: 'WARNING' };
    const fetchImpl = action1(all);
    const result = await gateway(fetchImpl).callTool('missing_updates_overview', { orgId: 'org-1' });
    expect(result.isError).toBeUndefined();
    expect(fetchImpl.mock.calls.filter(([url]) => String(url).includes('/endpoints/managed/'))).toHaveLength(2);
    const data = result.structuredContent as Record<string, unknown>;
    expect(MISSING_UPDATES_OVERVIEW_OUTPUT.safeParse(data).success).toBe(true);
    expect(result.content[0]!.text).toBe(`Action1 computers missing updates.\n\n${JSON.stringify(data)}`);
    expect(data).toMatchObject({
      organizationId: 'org-1',
      readAt: '2026-12-14T09:00:00Z',
      complete: true,
      totals: {
        endpoints: 150,
        withMissingUpdates: 4,
        withMissingCritical: 2,
        offline: 1,
        stale: 1,
        rebootRequired: 1,
        missingUpdates: 15,
        missingCritical: 6,
        vulnerabilities: 6,
        vulnerabilitiesCritical: 2,
      },
      rowsTotal: 4,
    });
    const rows = data.rows as Array<Record<string, unknown>>;
    expect(rows.map(row => row.name)).toEqual(['PC-120', 'PC-010', 'PC-005', 'PC-021']);
    expect(rows[0]).toEqual({
      id: 'ep-120',
      name: 'PC-120',
      organizationId: 'org-1',
      os: 'Windows 11 (24H2)',
      user: null,
      connection: 'Disconnected',
      onlineStatus: 'ERROR',
      lastSeen: '2026-10-01T07:30:00Z',
      stale: true,
      updateStatus: 'ERROR',
      missingUpdates: 5,
      missingCritical: 3,
      missingOther: 2,
      rebootRequired: false,
      vulnerabilities: 6,
      vulnerabilitiesCritical: 2,
      vulnerabilitiesOther: 4,
    });
    // A value Action1 did not give is null, never left out.
    expect(rows[3]).toEqual({
      id: 'ep-21',
      name: 'PC-021',
      organizationId: null,
      os: null,
      user: null,
      connection: null,
      onlineStatus: null,
      lastSeen: null,
      stale: false,
      updateStatus: 'WARNING',
      missingUpdates: null,
      missingCritical: null,
      missingOther: null,
      rebootRequired: null,
      vulnerabilities: null,
      vulnerabilitiesCritical: null,
      vulnerabilitiesOther: null,
    });
    expect(JSON.stringify(result)).not.toMatch(/10\.0\.0\.1|00:11:22|SN-1|example\.com/);
  });

  it('limits the rows but not the totals', async () => {
    const all = Array.from({ length: 40 }, (_, i) => endpoint(i + 1, { missing_updates: { critical: 0, other: i + 1 } }));
    const result = await gateway(action1(all)).callTool('missing_updates_overview', { orgId: 'org-1', limit: 3 });
    const data = result.structuredContent as { rowsTotal: number; rows: Array<{ name: string }>; totals: { missingUpdates: number } };
    expect(data.rowsTotal).toBe(40);
    expect(data.rows.map(row => row.name)).toEqual(['PC-040', 'PC-039', 'PC-038']);
    expect(data.totals.missingUpdates).toBe((40 * 41) / 2);
    expect((await gateway(action1(all)).callTool('missing_updates_overview', { orgId: 'org-1', limit: 101 })).isError).toBe(true);
  });

  it('is not complete when there are more computers than it reads', async () => {
    const all = Array.from({ length: 1_050 }, (_, i) => endpoint(i + 1));
    const fetchImpl = action1(all);
    const data = (await gateway(fetchImpl).callTool('missing_updates_overview', { orgId: 'org-1' })).structuredContent as Record<string, unknown>;
    expect(data.complete).toBe(false);
    expect((data.totals as { endpoints: number }).endpoints).toBe(1_000);
    expect(fetchImpl.mock.calls.filter(([url]) => String(url).includes('/endpoints/managed/'))).toHaveLength(10);
  });

  it('is complete at exactly the limit', async () => {
    const all = Array.from({ length: 1_000 }, (_, i) => endpoint(i + 1));
    const data = (await gateway(action1(all)).callTool('missing_updates_overview', { orgId: 'org-1' })).structuredContent as Record<string, unknown>;
    expect(data.complete).toBe(true);
  });

  it('is not complete when a later page cannot be read, and fails when the first cannot', async () => {
    const all = Array.from({ length: 150 }, (_, i) => endpoint(i + 1));
    const later = await gateway(action1(all, 100)).callTool('missing_updates_overview', { orgId: 'org-1' });
    expect(later.isError).toBeUndefined();
    expect(later.structuredContent).toMatchObject({ complete: false, totals: { endpoints: 100 } });
    const first = await gateway(action1(all, 0)).callTool('missing_updates_overview', { orgId: 'org-1' });
    expect(first.isError).toBe(true);
    expect(first.failure).toEqual({ httpStatus: 500 });
  });

  it('passes an answer that does not fit its form on as text, without structuredContent', async () => {
    vi.spyOn(MISSING_UPDATES_OVERVIEW_OUTPUT, 'safeParse').mockReturnValue({ success: false } as never);
    const result = await gateway(action1([endpoint(1)])).callTool('missing_updates_overview', { orgId: 'org-1' });
    expect(result.isError).toBeUndefined();
    expect(result).not.toHaveProperty('structuredContent');
    expect(result.content[0]!.text).toMatch(/^Action1 computers missing updates\.\n\n\{"organizationId":"org-1"/);
  });

  it('keeps paging when Action1 gives no total, and is not complete after a page that is not a list', async () => {
    const all = Array.from({ length: 150 }, (_, i) => endpoint(i + 1));
    for (const total of [null, '']) {
      const fetchImpl = vi.fn<typeof fetch>(async url => {
        const parsed = new URL(String(url));
        if (parsed.pathname.endsWith('/oauth2/token')) return json({ access_token: ACCESS_TOKEN, expires_in: 3600 });
        const from = Number(parsed.searchParams.get('from'));
        return json({ total_items: total, items: all.slice(from, from + 100) });
      });
      const data = (await gateway(fetchImpl).callTool('missing_updates_overview', { orgId: 'org-1' })).structuredContent;
      expect(data).toMatchObject({ complete: true, totals: { endpoints: 150 } });
    }
    const broken = vi.fn<typeof fetch>(async url => {
      const parsed = new URL(String(url));
      if (parsed.pathname.endsWith('/oauth2/token')) return json({ access_token: ACCESS_TOKEN, expires_in: 3600 });
      return Number(parsed.searchParams.get('from')) === 0 ? json({ total_items: 150, items: all.slice(0, 100) }) : json({});
    });
    const data = (await gateway(broken).callTool('missing_updates_overview', { orgId: 'org-1' })).structuredContent;
    expect(data).toMatchObject({ complete: false, totals: { endpoints: 100 } });
    const empty = vi.fn<typeof fetch>(async url =>
      String(url).endsWith('/oauth2/token') ? json({ access_token: ACCESS_TOKEN, expires_in: 3600 }) : json({}),
    );
    expect((await gateway(empty).callTool('missing_updates_overview', { orgId: 'org-1' })).structuredContent).toMatchObject({
      complete: false,
      totals: { endpoints: 0 },
    });
  });

  it('does not read a count Action1 did not give as zero, and puts critical by status first', async () => {
    const all = [
      endpoint(1, { update_status: 'WARNING', missing_updates: { critical: 0, other: 9 } }),
      endpoint(2, { update_status: 'ERROR', missing_updates: { critical: null, other: 0 } }),
      endpoint(3, { update_status: 'ERROR', missing_updates: {} }),
    ];
    const data = (await gateway(action1(all)).callTool('missing_updates_overview', { orgId: 'org-1' })).structuredContent as {
      rows: Array<{ name: string; missingUpdates: number | null; missingCritical: number | null }>;
      totals: { withMissingUpdates: number; withMissingCritical: number; missingUpdates: number };
    };
    expect(data.rows.map(row => row.name)).toEqual(['PC-002', 'PC-003', 'PC-001']);
    expect(data.rows[0]).toMatchObject({ missingUpdates: null, missingCritical: null });
    expect(data.totals).toMatchObject({ withMissingUpdates: 3, withMissingCritical: 2, missingUpdates: 9 });
  });

  it('adds the vulnerability counts Action1 gave, and is not complete with an entry that is not a computer', async () => {
    const all = [endpoint(1, { vulnerabilities: { other: 7 } }), null, 'x', endpoint(2, { vulnerabilities: { critical: 1, other: 2 } })];
    const data = (await gateway(action1(all)).callTool('missing_updates_overview', { orgId: 'org-1' })).structuredContent;
    expect(data).toMatchObject({ complete: false, totals: { endpoints: 2, vulnerabilities: 10, vulnerabilitiesCritical: 1 } });
  });

  it('gives Action1 times as ISO 8601 in UTC', () => {
    expect(isoTime('2026-11-20 08:00:00')).toBe('2026-11-20T08:00:00Z');
    expect(isoTime('2026-11-20T08:00:00.123Z')).toBe('2026-11-20T08:00:00Z');
    expect(isoTime('2026-11-20T08:00:00+0100')).toBe('2026-11-20T07:00:00Z');
    expect(isoTime('2026-11-20T22:00:00-05:00')).toBe('2026-11-21T03:00:00Z');
    expect(isoTime('2026-02-30 08:00:00')).toBeNull();
    expect(isoTime('yesterday')).toBeNull();
    expect(isoTime('2026-13-45 08:00:00')).toBeNull();
    expect(isoTime(null)).toBeNull();
  });
});
