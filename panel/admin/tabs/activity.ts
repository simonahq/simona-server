import { button, dialog, el, icon, node, row } from '../../helpers/controls.js';
import type { AuditEvent } from '../../helpers/types.js';

function showEventDetails(event: AuditEvent): void {
  const d = event.device;
  const entries: Array<[string, string | number | undefined]> = [
    ['Action', event.action],
    ['Result', event.status],
    ['Account', event.actor],
    ['Target', event.subject],
    ['Local time', new Date(event.at * 1000).toLocaleString()],
    ['UTC', new Date(event.at * 1000).toISOString()],
    ['Peer IP', event.peer],
    ['OS', d?.os],
    ['Architecture', d?.arch],
    ['Host / Device', d?.host],
    ['OS User', d?.os_user],
    ['Client', d?.client],
    ['Version', d?.version],
    ['Installation', d?.id],
    ['Role', event.role],
    ['Changed paths', event.changes?.join(', ')],
  ];

  const optionalKeys = new Set([
    'Architecture',
    'Host / Device',
    'OS User',
    'Installation',
    'Role',
    'Changed paths',
    'Target',
  ]);

  dialog('Event details', [], null);
  const fields = el('fields');
  for (const [key, value] of entries) {
    if (!value && optionalKeys.has(key)) {
      continue;
    }
    row(fields, key, node('strong', String(value ?? 'Unavailable')));
  }
}

function matchAction(action: string, filter: string): boolean {
  if (filter === 'all') {
    return true;
  }
  if (filter === 'auth') {
    return ['login', 'register', 'panel', 'logout'].includes(action);
  }
  if (filter === 'run') {
    return action === 'run';
  }
  if (filter === 'files') {
    return ['save', 'discard', 'release', 'publish', 'unit'].includes(action);
  }
  if (filter === 'admin') {
    return [
      'grant',
      'ban',
      'reset_password',
      'reset_hwid',
      'delete_user',
      'invite_create',
      'invite_revoke',
      'remove',
      'client_release',
    ].includes(action);
  }
  return true;
}

export interface ActivityController {
  setLogs(next: AuditEvent[]): void;
  reset(): void;
}

export function createActivityController(): ActivityController {
  let logs: AuditEvent[] = [];
  let page = 1;

  function render(): void {
    const query = el<HTMLInputElement>('filter').value.trim().toLowerCase();
    const actionFilter = el<HTMLSelectElement>('filter-action').value;
    const statusFilter = el<HTMLSelectElement>('filter-status').value;
    const sortMode = el<HTMLSelectElement>('sort-events').value;
    const pageSize = Math.max(
      1,
      Number(el<HTMLSelectElement>('page-size').value) || 25,
    );

    const filtered = logs.filter((event) => {
      if (!matchAction(event.action, actionFilter)) {
        return false;
      }
      if (statusFilter === 'ok' && event.status !== 200) {
        return false;
      }
      if (statusFilter === 'err' && event.status === 200) {
        return false;
      }
      if (query && !JSON.stringify(event).toLowerCase().includes(query)) {
        return false;
      }
      return true;
    });

    filtered.sort((a, b) => {
      if (sortMode === 'time-asc') {
        return a.at - b.at;
      }
      if (sortMode === 'actor-asc') {
        return (
          String(a.actor ?? '').localeCompare(String(b.actor ?? '')) ||
          b.at - a.at
        );
      }
      if (sortMode === 'action-asc') {
        return (
          String(a.action ?? '').localeCompare(String(b.action ?? '')) ||
          b.at - a.at
        );
      }
      if (sortMode === 'status-desc') {
        return b.status - a.status || b.at - a.at;
      }
      return b.at - a.at;
    });

    const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
    page = Math.min(Math.max(1, page), totalPages);
    const start = (page - 1) * pageSize;
    const slice = filtered.slice(start, start + pageSize);

    const eventsContainer = el('events');
    eventsContainer.replaceChildren();
    for (const event of slice) {
      const control = node('button', '', 'event');
      const devLabel =
        [event.device?.os, event.device?.host ?? event.device?.os_user]
          .filter(Boolean)
          .join(' · ') ||
        event.peer ||
        '';
      control.append(
        node('span', new Date(event.at * 1000).toLocaleString()),
        node('strong', event.actor ?? 'Unknown'),
        node('div', event.action + (event.subject ? ` · ${event.subject}` : '')),
        node('span', devLabel),
        node(
          'small',
          String(event.status),
          event.status === 200 ? 'ok' : 'failed',
        ),
        icon('next'),
      );
      control.onclick = () => showEventDetails(event);
      eventsContainer.append(control);
    }
    if (eventsContainer.childElementCount === 0) {
      eventsContainer.append(node('p', 'No matching events', 'empty'));
    }

    const pager = el('pager');
    pager.replaceChildren();
    const summary =
      filtered.length > 0
        ? `Showing ${start + 1}–${start + slice.length} of ${filtered.length}`
        : '0 events';
    const nav = node('div', '', 'pager-nav');
    const firstBtn = button('«', () => { page = 1; render(); }, null, 'quiet');
    const prevBtn = button('Prev', () => { page--; render(); }, null, 'quiet');
    const nextBtn = button('Next', () => { page++; render(); }, null, 'quiet');
    const lastBtn = button('»', () => { page = totalPages; render(); }, null, 'quiet');
    firstBtn.disabled = prevBtn.disabled = page <= 1;
    nextBtn.disabled = lastBtn.disabled = page >= totalPages;
    nav.append(
      firstBtn,
      prevBtn,
      node('span', `Page ${page} / ${totalPages}`),
      nextBtn,
      lastBtn,
    );
    pager.append(node('span', summary), nav);
  }

  el('filter').oninput = () => {
    page = 1;
    render();
  };
  for (const id of ['filter-action', 'filter-status', 'sort-events', 'page-size']) {
    el(id).onchange = () => {
      page = 1;
      render();
    };
  }

  return {
    setLogs(next: AuditEvent[]): void {
      logs = next;
      render();
    },
    reset(): void {
      el<HTMLInputElement>('filter').value = '';
      el<HTMLSelectElement>('filter-action').value = 'all';
      el<HTMLSelectElement>('filter-status').value = 'all';
      el<HTMLSelectElement>('sort-events').value = 'time-desc';
      page = 1;
      logs = [];
      el('events').replaceChildren();
      el('pager').replaceChildren();
    },
  };
}
