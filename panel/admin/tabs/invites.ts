import type { ApiClient } from '../../helpers/api.js';
import { button, dialog, el, node, row } from '../../helpers/controls.js';
import type { InviteCreateResponse, InviteRecord } from '../../helpers/types.js';

function showInviteCode(res: InviteCreateResponse): void {
  dialog(
    'Invite created (shown once)',
    [
      [
        'code',
        'Invite code — copy now, it cannot be recovered',
        res.code,
        null,
        { required: false },
      ],
    ],
    null,
  );
  const input = el('fields').querySelector<HTMLInputElement>(
    'input[name="code"]',
  );
  if (input) {
    input.readOnly = true;
    input.onclick = () => input.select();
  }
  const copyBtn = button(
    'Copy code',
    async () => {
      await navigator.clipboard.writeText(res.code);
      el('status').textContent = 'Invite code copied.';
    },
    null,
    'primary',
  );
  el('fields').append(copyBtn);
}

export function renderInvites(
  client: ApiClient,
  items: InviteRecord[],
): void {
  const invList = el('invite-list');
  invList.replaceChildren();
  const nowSec = Math.floor(Date.now() / 1000);
  if (items.length === 0) {
    invList.append(node('p', 'No invites yet', 'empty'));
    return;
  }

  for (const item of items) {
    const expired = Boolean(item.expires_at && item.expires_at <= nowSec);
    const exhausted = item.uses >= item.max_uses;
    const state = item.revoked
      ? 'REVOKED'
      : expired
        ? 'EXPIRED'
        : exhausted
          ? 'USED'
          : 'ACTIVE';
    const stateCls = state === 'ACTIVE' ? 'tag bin' : 'tag warn';
    const info = [
      item.note,
      `${item.uses}/${item.max_uses} uses`,
      item.used_by?.length ? `by ${item.used_by.join(', ')}` : '',
    ]
      .filter(Boolean)
      .join(' · ');

    const revokeBtn = button(
      'Revoke',
      () => {
        if (confirm(`Revoke invite ${item.tag}?`)) {
          return client.api('invite_revoke', { tag: item.tag });
        }
        return undefined;
      },
      null,
      'quiet danger',
    );
    revokeBtn.disabled = state !== 'ACTIVE';
    row(
      invList,
      node('strong', item.tag),
      node('span', info),
      node('span', item.role.toUpperCase(), 'tag'),
      node('span', state, stateCls),
      revokeBtn,
    );
  }
}

export function bindInviteCreation(
  client: ApiClient,
  getRoles: () => string[],
): void {
  el('new-invite').onclick = () => {
    const roles = getRoles();
    dialog(
      'Create invite',
      [
        ['role', 'Role', roles[0] ?? '', roles],
        [
          'note',
          'Note (optional)',
          '',
          null,
          { optional: true, placeholder: 'Who is this invite for?' },
        ],
        ['max_uses', 'Max uses', '1', null, { placeholder: '1' }],
        [
          'ttl_hours',
          'Expires in',
          '168',
          [
            ['24', '24 hours'],
            ['168', '7 days'],
            ['720', '30 days'],
            ['0', 'Never'],
          ],
        ],
      ],
      async (values) => {
        const maxUses = Math.max(1, Math.min(100, Number(values.max_uses) || 1));
        const ttlHours = Number(values.ttl_hours) || 0;
        const res = await client.api<InviteCreateResponse>('invite_create', {
          role: values.role,
          note: values.note.trim(),
          max_uses: maxUses,
          ttl_hours: ttlHours > 0 ? ttlHours : null,
        });
        setTimeout(() => showInviteCode(res), 0);
      },
      'Create',
    );
  };
}
