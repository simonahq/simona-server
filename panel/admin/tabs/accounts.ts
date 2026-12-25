import type { ApiClient } from '../../helpers/api.js';
import { button, dialog, el, node, row, run } from '../../helpers/controls.js';
import type { UserTuple } from '../../helpers/types.js';

export function renderAccounts(
  client: ApiClient,
  users: UserTuple[],
  roles: string[],
): void {
  const container = el('users');
  container.replaceChildren();
  if (users.length === 0) {
    container.append(node('p', 'No accounts', 'empty'));
    return;
  }

  for (const [nick, role, banned, hwidBound, invitedBy, portalPath] of users) {
    const select = document.createElement('select');
    for (const r of roles) {
      select.append(new Option(r, r));
    }
    select.value = role;
    select.onchange = run(async () => {
      try {
        await client.api('grant', { nick, role: select.value });
      } catch (error) {
        select.value = role;
        throw error;
      }
    });

    const portalBtn = button(
      'Portal',
      async () => {
        if (!portalPath) {
          return;
        }
        const url = `${window.location.origin}${portalPath}`;
        await navigator.clipboard.writeText(url);
        el('status').textContent = `Copied portal link for ${nick}.`;
      },
      null,
      'quiet',
    );
    portalBtn.disabled = !portalPath;

    const passBtn = button(
      'Password',
      () => {
        dialog(
          `Change password · ${nick}`,
          [
            [
              'password',
              'New password (12–128 bytes)',
              '',
              null,
              { placeholder: 'Enter new password' },
            ],
          ],
          async (values) => {
            if (new TextEncoder().encode(values.password).length < 12) {
              throw new Error('Password must be 12–128 bytes.');
            }
            await client.api('reset_password', {
              nick,
              password: values.password,
            });
          },
          'Update',
        );
      },
      null,
      'quiet',
    );

    const hwidBtn = button(
      'Reset HWID',
      () => {
        if (confirm(`Reset device lock (HWID) for ${nick}?`)) {
          return client.api('reset_hwid', { nick });
        }
        return undefined;
      },
      null,
      'quiet',
    );
    hwidBtn.disabled = !hwidBound;

    const banBtn = button(
      banned ? 'Unban' : 'Ban',
      () => {
        if (confirm(`${banned ? 'Unban' : 'Ban'} ${nick}?`)) {
          return client.api('ban', { nick, banned: !banned });
        }
        return undefined;
      },
      null,
      banned ? 'quiet' : 'quiet danger',
    );

    const delBtn = button(
      '',
      () => {
        if (confirm(`Delete account ${nick}?`)) {
          return client.api('delete_user', { nick });
        }
        return undefined;
      },
      'remove',
      'quiet danger',
    );
    delBtn.setAttribute('aria-label', `Delete ${nick}`);
    delBtn.title = `Delete ${nick}`;

    const cols: Array<Node | string> = [node('strong', nick)];
    if (invitedBy) {
      cols.push(node('span', `via ${invitedBy}`));
    }
    if (hwidBound) {
      cols.push(node('span', 'HWID', 'tag bin'));
    }
    if (banned) {
      cols.push(node('span', 'BANNED', 'tag warn'));
    }
    row(container, ...cols, select, portalBtn, hwidBtn, passBtn, banBtn, delBtn);
  }
}
