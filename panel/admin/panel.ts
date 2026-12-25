import { createApiClient } from '../helpers/api.js';
import { el, initControls, run } from '../helpers/controls.js';
import { createFileBrowser } from './files.js';
import { renderAccounts } from './tabs/accounts.js';
import { createActivityController } from './tabs/activity.js';
import { bindInviteCreation, renderInvites } from './tabs/invites.js';
import { bindReleaseUpload, renderReleases } from './tabs/releases.js';
import type {
  ClientReleasesResponse,
  InvitesResponse,
  LogsResponse,
  PanelLoginResponse,
  ServerLimits,
  UsersResponse,
} from '../helpers/types.js';

initControls();

let token = '';
let controller: AbortController | undefined;
let currentRoles: string[] = [];
let currentLimits: ServerLimits = {};

const client = createApiClient(
  () => token,
  () => controller?.signal,
  () => setSession(''),
);

const drawFiles = createFileBrowser(client);
const activity = createActivityController();

function setSession(value: string): void {
  controller?.abort();
  controller = new AbortController();
  token = value;

  el('manage').hidden = el('exit').hidden = !value;
  el('login').hidden = Boolean(value);
  el<HTMLInputElement>('folder').value = '';
  activity.reset();
  drawFiles([], []);

  el<HTMLDialogElement>('modal').close();
  el('fields').replaceChildren();
  el('users').replaceChildren();
  el('invite-list').replaceChildren();
  document.getElementById('release-list')?.replaceChildren();
}

async function sync(): Promise<void> {
  const [usersResp, audit, inv, rel] = await Promise.all([
    client.api<UsersResponse>('users'),
    client.api<LogsResponse>('logs'),
    client.api<InvitesResponse>('invites'),
    client
      .api<ClientReleasesResponse>('client_releases')
      .catch(() => ({ releases: [] })),
  ]);

  const { users, products, drafts, roles, limits } = usersResp;
  currentRoles = roles;
  currentLimits = limits;
  activity.setLogs(audit.events);
  drawFiles(drafts, products, roles, limits);
  renderAccounts(client, users, roles);
  renderInvites(client, inv.invites ?? []);
  renderReleases(rel.releases);
}

async function watch(signal: AbortSignal): Promise<void> {
  while (!signal.aborted) {
    let reader: ReadableStreamDefaultReader<string> | undefined;
    try {
      const response = await client.request('subscribe');
      if (!response.body) {
        throw new Error('Missing stream body');
      }
      reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
      let pending = '';
      for (;;) {
        const { value, done } = await reader.read();
        if (done) {
          break;
        }
        pending += value;
        const parts = pending.split('\n\n');
        pending = parts.pop() ?? '';
        if (parts.includes('data: sync')) {
          await sync();
        }
      }
    } catch {
      if (signal.aborted) {
        return;
      }
    } finally {
      await reader?.cancel().catch(() => {});
    }
    if (signal.aborted) {
      return;
    }
    await new Promise<void>((resolve) => setTimeout(resolve, 3000));
  }
}

const tabs = document.querySelectorAll<HTMLButtonElement>('[data-page]');
for (const tab of tabs) {
  tab.onclick = () => {
    for (const other of tabs) {
      const pageId = other.dataset.page;
      if (pageId) {
        const sec = el(pageId);
        const active = other === tab;
        sec.hidden = !active;
        sec.classList.remove('page-enter');
        if (active) {
          void sec.offsetWidth;
          sec.classList.add('page-enter');
        }
      }
      other.setAttribute('aria-pressed', String(other === tab));
    }
  };
}
tabs[0]?.click();

el<HTMLFormElement>('login').onsubmit = run(async () => {
  const passwordInput = el<HTMLInputElement>('password');
  const password = passwordInput.value;
  passwordInput.value = '';
  const res = await client.api<PanelLoginResponse>('panel', {
    nick: el<HTMLInputElement>('nick').value,
    password,
  });
  setSession(res.token);
  if (controller) {
    void watch(controller.signal);
  }
});

bindInviteCreation(client, () => currentRoles);
bindReleaseUpload(client, () => currentLimits);

el('exit').onclick = run(async () => {
  try {
    await client.api('logout');
  } finally {
    setSession('');
  }
});
