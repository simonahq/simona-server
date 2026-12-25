import type { ApiClient } from '../../helpers/api.js';
import { dialog, el, fmtBytes, node, row, run } from '../../helpers/controls.js';
import type {
  ClientReleaseInfo,
  ServerLimits,
  UploadInitResponse,
} from '../../helpers/types.js';

export function renderReleases(releases: ClientReleaseInfo[]): void {
  const relList = document.getElementById('release-list');
  if (!relList) {
    return;
  }
  relList.replaceChildren();
  if (releases.length === 0) {
    relList.append(node('p', 'No client releases published', 'empty'));
    return;
  }
  for (const r of releases) {
    const meta = `v${r.version} · ${fmtBytes(r.size)} · ${r.sha256.slice(0, 12)}…`;
    row(
      relList,
      node('strong', r.platform.toUpperCase()),
      node('span', meta),
      node('span', new Date(r.updated_at * 1000).toLocaleString()),
    );
  }
}

async function uploadClientBinary(
  client: ApiClient,
  limits: ServerLimits,
  platform: 'linux' | 'windows',
  version: string,
  file: File,
): Promise<void> {
  if (!limits.file || !limits.chunk) {
    throw new Error('Server limits have not loaded yet.');
  }
  if (file.size > limits.file) {
    throw new Error(
      `${file.name} exceeds the ${fmtBytes(limits.file)} file limit.`,
    );
  }
  const init = await client.api<UploadInitResponse>('upload_init', {
    size: file.size,
    text: false,
  });
  const totalChunks = Math.ceil(file.size / limits.chunk);
  const status = el('status');
  for (let seq = 0; seq < totalChunks; seq++) {
    const start = seq * limits.chunk;
    const buf = await file
      .slice(start, Math.min(file.size, start + limits.chunk))
      .arrayBuffer();
    const pct = Math.round(((seq + 1) / totalChunks) * 100);
    status.textContent = `Uploading ${platform} v${version} (${pct}%)…`;
    await client.rawPost('upload_chunk', buf, {
      'Content-Type': 'application/octet-stream',
      'X-Upload-Id': init.id,
      'X-Chunk-Seq': String(seq),
    });
  }
  const finished = await client.api<{ blob: string }>('upload_finish', {
    id: init.id,
  });
  await client.api('client_release', {
    platform,
    version,
    blob: finished.blob,
  });
  status.textContent = `Published ${platform} v${version}`;
}

export function bindReleaseUpload(
  client: ApiClient,
  getLimits: () => ServerLimits,
): void {
  const releaseBtn = document.getElementById('new-release');
  const releaseFile = document.getElementById(
    'release-file',
  ) as HTMLInputElement | null;
  if (!releaseBtn || !releaseFile) {
    return;
  }
  releaseBtn.onclick = () => {
    dialog(
      'Publish client update',
      [
        [
          'platform',
          'Platform',
          'linux',
          [
            ['linux', 'Linux'],
            ['windows', 'Windows'],
          ],
        ],
        ['version', 'Version (semver)', '0.1.0', null, { placeholder: '0.2.0' }],
      ],
      (values) => {
        const platform = values.platform === 'windows' ? 'windows' : 'linux';
        const version = values.version.trim();
        if (!/^\d+\.\d+\.\d+(-[A-Za-z0-9.]+)?$/.test(version)) {
          throw new Error('Use semver format (e.g. 0.2.0).');
        }
        releaseFile.onchange = run(async () => {
          const file = releaseFile.files?.[0];
          releaseFile.value = '';
          if (!file) {
            return;
          }
          await uploadClientBinary(client, getLimits(), platform, version, file);
        });
        releaseFile.click();
      },
      'Choose binary',
    );
  };
}
