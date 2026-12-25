import type { ApiClient } from '../helpers/api.js';
import { button, dialog, el, fmtBytes, icon, node, row, run } from '../helpers/controls.js';
import type {
  BlobDescriptor,
  BlobTextResponse,
  CleanupMode,
  DialogFieldSpec,
  DraftFileEntry,
  DraftSummary,
  DraftWorkspace,
  ProductManifest,
  ProductSummary,
  ServerLimits,
  TargetOs,
  UnitKind,
  UnitSpec,
  UploadInitResponse,
} from '../helpers/types.js';

function parseArgs(raw: string): string[] {
  const out: string[] = [];
  let cur = '';
  let quote: string | null = null;

  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote !== null) {
      if (ch === quote) {
        quote = null;
      } else {
        cur += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur.length > 0) {
        out.push(cur);
        cur = '';
      }
    } else {
      cur += ch;
    }
  }

  if (cur.length > 0) {
    out.push(cur);
  }
  return out;
}

function formatArgs(args?: string[]): string {
  if (!Array.isArray(args)) {
    return '';
  }
  return args
    .map((arg) =>
      /[\s"']/.test(arg) ? `"${arg.replace(/"/g, '\\"')}"` : arg,
    )
    .join(' ');
}

function unitBadge(path: string): string | null {
  const fileName = path.split('/').pop();
  if (fileName === 'unit.linux.json') {
    return 'LINUX';
  }
  if (fileName === 'unit.windows.json') {
    return 'WINDOWS';
  }
  if (fileName === 'unit.json') {
    return 'ALL OS';
  }
  return null;
}

function isUnitFile(path: string): boolean {
  return /(^|\/)unit(\.(windows|linux))?\.json$/.test(path);
}

function triggerDownload(blob: Blob, fileName: string): void {
  const anchor = document.createElement('a');
  anchor.href = URL.createObjectURL(blob);
  anchor.download = fileName;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(anchor.href), 1000);
}

export type FileBrowserUpdate = (
  folders: DraftSummary[],
  live: ProductSummary[],
  roles?: string[],
  settings?: ServerLimits,
) => void;

export function createFileBrowser(client: ApiClient): FileBrowserUpdate {
  let drafts: DraftSummary[] = [];
  let products: ProductSummary[] = [];
  let roleOptions: string[] = [];
  let limits: ServerLimits = {};
  let name = '';
  let prefix = '';
  let draft: DraftWorkspace | null = null;

  const list = el('products');
  const actions = el('actions');

  function home(): void {
    name = '';
    prefix = '';
    draft = null;
    render();
  }

  async function open(folder: string): Promise<void> {
    draft = await client.api<DraftWorkspace>('workspace', { name: folder });
    name = folder;
    prefix = '';
    render();
  }

  async function save(
    next: { files: Record<string, DraftFileEntry>; dirs: string[]; revision?: string },
    target = name,
  ): Promise<void> {
    const result = await client.api<DraftWorkspace>('save', {
      name: target,
      ...next,
    });
    if (name !== target) {
      prefix = '';
    }
    draft = result;
    name = target;
    render();
  }

  function isLocal(path: string): boolean {
    return (
      path.startsWith(prefix) && !path.slice(prefix.length).includes('/')
    );
  }

  function subfolder(path: string): void {
    prefix = path;
    render();
  }

  function mkdir(): void {
    dialog(
      'New folder',
      [['name', 'Folder name', '']],
      async (values) => {
        const part = values.name.trim();
        if (!part || part.includes('/')) {
          throw new Error('Choose a single folder name.');
        }
        if (!draft) {
          await save({ files: {}, dirs: [] }, part);
          return;
        }
        const path = `${prefix}${part}`;
        if (draft.dirs.includes(path)) {
          throw new Error('Folder already exists.');
        }
        await save({ ...draft, dirs: [...draft.dirs, path] });
        subfolder(`${path}/`);
      },
      'Create',
    );
  }

  function put(path: string, value: string): Promise<void> {
    if (!draft) {
      return Promise.reject(new Error('No workspace is open.'));
    }
    return save({
      ...draft,
      files: { ...draft.files, [path]: value },
    });
  }

  function manifest(): void {
    if (!draft) {
      throw new Error('No workspace is open.');
    }
    if (roleOptions.length === 0) {
      throw new Error('Roles have not loaded. Reopen the workspace.');
    }
    const raw =
      typeof draft.files['product.json'] === 'string'
        ? draft.files['product.json']
        : '{}';
    const current = JSON.parse(raw) as ProductManifest;
    const defaultId =
      name
        .toLowerCase()
        .replace(/[^a-z0-9_-]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 32) || 'product';

    dialog(
      'product.json',
      [
        ['id', 'Product ID', current.id ?? defaultId],
        ['title', 'Title', current.title ?? name],
        ['role', 'Access role', current.role ?? roleOptions[0], roleOptions],
        [
          'mode',
          'Delivery mode',
          current.mode ?? 'run',
          [
            ['run', 'Launch only (hide raw links)'],
            ['links', 'Raw links only (script hub)'],
            ['both', 'Launch + Raw links'],
          ],
        ],
      ],
      (values) => {
        if (!/^[A-Za-z0-9_-]{3,32}$/.test(values.id)) {
          throw new Error('Use 3–32 letters, digits, - or _ for the ID.');
        }
        return put('product.json', JSON.stringify(values, null, 2));
      },
    );
  }

  function unitDialog(editPath: string | null): void {
    if (!draft) {
      return;
    }
    const workspace = draft;
    const allFiles = Object.keys(workspace.files)
      .filter((p) => p !== 'product.json' && !isUnitFile(p))
      .sort((a, b) => {
        const al = isLocal(a) ? 0 : 1;
        const bl = isLocal(b) ? 0 : 1;
        return al - bl || a.localeCompare(b);
      });

    const curName = editPath
      ? (editPath.split('/').pop() ?? 'unit.linux.json')
      : 'unit.linux.json';
    const rawUnit =
      editPath && typeof workspace.files[editPath] === 'string'
        ? workspace.files[editPath]
        : '{}';
    const current = JSON.parse(rawUnit) as Partial<UnitSpec>;
    const defaultOs: TargetOs =
      curName === 'unit.windows.json'
        ? 'windows'
        : curName === 'unit.json'
          ? 'all'
          : 'linux';

    const entryField: DialogFieldSpec =
      allFiles.length > 0
        ? [
            'entry',
            'Entry file',
            current.entry && allFiles.includes(current.entry)
              ? current.entry
              : allFiles[0],
            allFiles,
          ]
        : [
            'entry',
            'Entry file (path in product)',
            current.entry ?? '',
            null,
            { placeholder: 'bin/run.sh or injector.exe' },
          ];

    dialog(
      'Unit configuration',
      [
        [
          'os',
          'Target OS',
          defaultOs,
          [
            ['linux', 'Linux (unit.linux.json)'],
            ['windows', 'Windows (unit.windows.json)'],
            ['all', 'All platforms (unit.json)'],
          ],
        ],
        [
          'kind',
          'Launch mode',
          current.kind ?? 'exec',
          [
            ['exec', 'Run executable / script (exec)'],
            ['shell', 'Run shell command (shell)'],
            ['open', 'Open in default app / viewer (open)'],
          ],
        ],
        entryField,
        [
          'args',
          'Arguments',
          formatArgs(current.args),
          null,
          { optional: true, placeholder: '--flag value' },
        ],
        [
          'command',
          'Custom shell command (shell mode only)',
          current.command ?? '',
          null,
          { optional: true, placeholder: './injector.exe --dll payload.dll' },
        ],
        [
          'cleanup',
          'Cleanup',
          current.cleanup ?? 'after_exit',
          [
            ['after_exit', 'Delete temp files after exit'],
            ['keep', 'Keep temp files'],
          ],
        ],
        [
          'memexec',
          'Execution mode',
          current.memexec === false ? 'file' : 'memory',
          [
            ['memory', 'In-memory when possible'],
            ['file', 'Extract to temporary files'],
          ],
        ],
      ],
      (values) => {
        const entry = values.entry.trim();
        if (!entry) {
          throw new Error('Specify an entry file.');
        }
        if (!Object.hasOwn(workspace.files, entry)) {
          throw new Error('Entry file does not exist in this product yet.');
        }
        const fileName =
          values.os === 'windows'
            ? 'unit.windows.json'
            : values.os === 'linux'
              ? 'unit.linux.json'
              : 'unit.json';

        const spec: UnitSpec = {
          kind: values.kind as UnitKind,
          entry,
          args: parseArgs(values.args ?? ''),
          cleanup: values.cleanup as CleanupMode,
        };
        if (values.memexec === 'file') {
          spec.memexec = false;
        }
        const cmd = (values.command ?? '').trim();
        if (cmd) {
          if (values.kind !== 'shell') {
            throw new Error('Custom command is only used in shell mode.');
          }
          spec.command = cmd;
        }

        const files: Record<string, DraftFileEntry> = { ...workspace.files };
        if (editPath && editPath !== `${prefix}${fileName}`) {
          delete files[editPath];
        }
        for (const path of Object.keys(files)) {
          if (path.split('/').pop() === fileName) {
            delete files[path];
          }
        }
        files[`${prefix}${fileName}`] = JSON.stringify(spec, null, 2);
        return save({ ...workspace, files });
      },
    );
  }

  async function edit(path?: string): Promise<void> {
    if (!draft) {
      return;
    }
    if (path === 'product.json') {
      manifest();
      return;
    }
    if (path && isUnitFile(path)) {
      unitDialog(path);
      return;
    }
    if (path) {
      const desc = draft.files[path];
      if (typeof desc === 'object' && desc !== null) {
        const inlineLimit = limits.inline_edit ?? 0;
        if (!desc.text || desc.size > inlineLimit) {
          await download(path);
          return;
        }
        const res = await client.api<BlobTextResponse>('blob_text', {
          blob: desc.blob,
        });
        dialog(
          `Edit ${path}`,
          [['text', 'Contents', res.text, 'text']],
          (values) => put(path, values.text),
        );
        return;
      }
    }

    const existingText =
      path && typeof draft.files[path] === 'string'
        ? (draft.files[path] as string)
        : '';
    const fields: DialogFieldSpec[] = path
      ? [['text', 'Contents', existingText, 'text']]
      : [
          ['name', 'File name', 'notes.txt'],
          ['text', 'Contents', existingText, 'text'],
        ];

    dialog(path ? 'Edit file' : 'New file', fields, (values) => {
      if (!draft) {
        throw new Error('No workspace is open.');
      }
      const key = path ?? `${prefix}${values.name.trim()}`;
      if (
        !path &&
        (!values.name.trim() ||
          Object.hasOwn(draft.files, key) ||
          values.name.includes('/'))
      ) {
        throw new Error('Choose a valid new file name.');
      }
      return put(key, values.text);
    });
  }

  async function download(path: string): Promise<void> {
    if (!draft) {
      return;
    }
    const entry = draft.files[path];
    const fileName = path.split('/').pop() ?? 'download';
    if (typeof entry === 'string') {
      triggerDownload(
        new Blob([entry], { type: 'application/octet-stream' }),
        fileName,
      );
      return;
    }
    const chunkSize = limits.chunk ?? 1;
    const chunksCount = Math.max(1, Math.ceil(entry.size / chunkSize));
    const parts: ArrayBuffer[] = [];
    const status = el('status');

    for (let seq = 0; seq < chunksCount; seq++) {
      const pct = Math.round(((seq + 1) / chunksCount) * 100);
      status.textContent = `Downloading ${fileName} (${pct}%)…`;
      const resp = await client.rawPost(
        'blob_get',
        JSON.stringify({ blob: entry.blob, seq }),
        { 'Content-Type': 'application/json' },
      );
      parts.push(await resp.arrayBuffer());
    }
    status.textContent = '';
    triggerDownload(
      new Blob(parts, { type: 'application/octet-stream' }),
      fileName,
    );
  }

  async function uploadBlob(file: File): Promise<BlobDescriptor> {
    if (!limits.file || !limits.chunk) {
      throw new Error('Server limits have not loaded. Reopen the workspace.');
    }
    if (file.size > limits.file) {
      throw new Error(
        `${file.name} exceeds the ${fmtBytes(limits.file)} file limit.`,
      );
    }
    const sampleBuf = await file
      .slice(0, Math.min(file.size, 8192))
      .arrayBuffer();
    const looksText = !new Uint8Array(sampleBuf).includes(0);
    const init = await client.api<UploadInitResponse>('upload_init', {
      size: file.size,
      text: looksText,
    });
    const totalChunks =
      file.size === 0 ? 0 : Math.ceil(file.size / limits.chunk);
    const status = el('status');

    for (let seq = 0; seq < totalChunks; seq++) {
      const start = seq * limits.chunk;
      const slice = file.slice(start, Math.min(file.size, start + limits.chunk));
      const buf = await slice.arrayBuffer();
      const pct = Math.round(((seq + 1) / totalChunks) * 100);
      status.textContent = `Uploading ${file.name} (${pct}%)…`;
      await client.rawPost('upload_chunk', buf, {
        'Content-Type': 'application/octet-stream',
        'X-Upload-Id': init.id,
        'X-Chunk-Seq': String(seq),
      });
    }
    return client.api<BlobDescriptor>('upload_finish', { id: init.id });
  }

  async function upload(input: HTMLInputElement): Promise<void> {
    const files: Record<string, DraftFileEntry> = { ...draft?.files };
    const dirs = new Set<string>(draft?.dirs ?? []);
    const isFolder = input === el('folder');
    const status = el('status');
    let target = name;

    try {
      if (!input.files || input.files.length === 0) {
        return;
      }
      const maxFile = limits.file ?? 0;
      for (const file of input.files) {
        if (maxFile > 0 && file.size > maxFile) {
          throw new Error(
            `${file.name} exceeds the ${fmtBytes(maxFile)} file limit.`,
          );
        }
      }
      for (const file of input.files) {
        const parts = isFolder ? file.webkitRelativePath.split('/') : [file.name];
        if (isFolder) {
          target = parts.shift() ?? target;
        }
        const full = `${prefix}${parts.join('/')}`;
        for (let i = 1; i < parts.length; i++) {
          dirs.add(parts.slice(0, i).join('/'));
        }
        if (Object.hasOwn(files, full) && !confirm(`Replace ${full}?`)) {
          return;
        }
        if (full === 'product.json' || isUnitFile(full)) {
          files[full] = await file.text();
        } else {
          files[full] = await uploadBlob(file);
        }
      }
      status.textContent = '';
      if (!target) {
        const first =
          input.files[0].name.replace(/\.[^.]+$/, '') || 'product';
        dialog(
          'Upload files',
          [['name', 'Folder name', first]],
          (values) => save({ files, dirs: [...dirs] }, values.name.trim()),
          'Create',
        );
        return;
      }
      await save({ ...draft, files, dirs: [...dirs] }, target);
    } finally {
      input.value = '';
      status.textContent = '';
    }
  }

  for (const inputId of ['folder', 'upload']) {
    const input = el<HTMLInputElement>(inputId);
    input.onchange = run(() => upload(input));
  }

  async function publish(): Promise<void> {
    if (!draft) {
      return;
    }
    const rawManifest = draft.files['product.json'];
    if (typeof rawManifest !== 'string') {
      manifest();
      return;
    }
    const { id } = JSON.parse(rawManifest) as { id: string };
    const old = products.find((p) => p.id === id);
    if (old && !confirm(`Replace published product ${id}?`)) {
      return;
    }
    await client.api('release', {
      name,
      revision: draft.revision,
      replace: old?.hash,
    });
    const status = el('status');
    const message = `Published ${id}`;
    status.textContent = message;
    setTimeout(() => {
      if (status.textContent === message) {
        status.textContent = '';
      }
    }, 2600);
  }

  function removeButton(
    label: string,
    fn: () => Promise<unknown> | unknown,
  ): HTMLButtonElement {
    const control = button(
      '',
      () => {
        if (confirm(`Delete ${label}?`)) {
          return fn();
        }
        return undefined;
      },
      'remove',
      'quiet danger',
    );
    control.setAttribute('aria-label', `Delete ${label}`);
    control.title = `Delete ${label}`;
    return control;
  }

  function fileMeta(
    path: string,
    entry: DraftFileEntry,
  ): Array<Node | string> {
    if (typeof entry === 'string') {
      const badge = unitBadge(path);
      const sz = fmtBytes(new Blob([entry]).size);
      return badge ? [node('span', badge, 'tag'), sz] : [sz];
    }
    const sz = fmtBytes(entry.size || 0);
    return entry.text ? [sz] : [node('span', 'BIN', 'tag bin'), sz];
  }

  function render(): void {
    actions.replaceChildren(
      button('New folder', mkdir, 'plus'),
      button(
        draft ? 'Upload files' : 'Upload folder',
        () => el(draft ? 'upload' : 'folder').click(),
        'upload',
      ),
    );
    list.replaceChildren();
    el('published').replaceChildren();
    const crumbs = el('crumbs');
    crumbs.replaceChildren(button('Workspace', home, null, 'quiet'));

    if (!draft) {
      actions.append(
        button('Upload files', () => el('upload').click(), 'upload'),
      );
      for (const d of drafts) {
        row(
          list,
          button(d.name, () => open(d.name), 'folder', 'quiet'),
          `${d.count}${d.count === 1 ? ' file' : ' files'}`,
          removeButton(d.name, () =>
            client.api('discard', { name: d.name, revision: d.revision }),
          ),
        );
      }
      if (drafts.length === 0) {
        const box = node('div', '', 'empty');
        box.append(
          icon('folder'),
          node('strong', 'No folders yet'),
          button('New folder', mkdir, 'plus', 'primary'),
        );
        list.append(box);
      }
      if (products.length > 0) {
        const live = el('published');
        live.append(node('h2', 'Published'));
        for (const p of products) {
          const tags: HTMLElement[] = [];
          if (p.units?.linux) {
            tags.push(node('span', 'LINUX', 'tag'));
          }
          if (p.units?.windows) {
            tags.push(node('span', 'WINDOWS', 'tag'));
          }
          if (p.unit) {
            tags.push(node('span', 'ALL OS', 'tag'));
          }
          if (tags.length === 0) {
            tags.push(node('span', 'NO UNIT', 'tag warn'));
          }
          row(
            live,
            node('strong', p.title),
            ...tags,
            p.id,
            p.role,
            removeButton(p.title, () => client.api('remove', { id: p.id })),
          );
        }
      }
      return;
    }

    const workspace = draft;
    actions.append(
      button('New file', () => edit(), 'file'),
      button('Create unit file', () => unitDialog(null), 'code'),
      button('Publish', publish, null, 'primary'),
    );
    crumbs.append(
      icon('next'),
      button(name, () => subfolder(''), null, 'quiet'),
    );

    let acc = '';
    for (const part of prefix.split('/').filter(Boolean)) {
      acc += `${part}/`;
      const dest = acc;
      crumbs.append(
        icon('next'),
        button(part, () => subfolder(dest), null, 'quiet'),
      );
    }

    const commands = node('div', '', 'commands');
    if (!workspace.files['product.json']) {
      commands.append(button('Create product.json', manifest, 'code'));
    }
    commands.append(button('Create unit file', () => unitDialog(null), 'code'));

    for (const path of workspace.dirs.filter(isLocal)) {
      row(
        list,
        button(
          path.slice(prefix.length),
          () => subfolder(`${path}/`),
          'folder',
          'quiet',
        ),
        'Folder',
        removeButton(path, () => {
          const nextDirs = workspace.dirs.filter(
            (d) => d !== path && !d.startsWith(`${path}/`),
          );
          const nextFiles = Object.fromEntries(
            Object.entries(workspace.files).filter(
              ([p]) => !p.startsWith(`${path}/`),
            ),
          );
          return save({ ...workspace, dirs: nextDirs, files: nextFiles });
        }),
      );
    }

    for (const [path, entry] of Object.entries(workspace.files).filter(([p]) =>
      isLocal(p),
    )) {
      row(
        list,
        button(
          path.slice(prefix.length),
          () => edit(path),
          path.endsWith('.json') ? 'code' : 'file',
          'quiet',
        ),
        ...fileMeta(path, entry),
        button('Download', () => download(path), null, 'quiet'),
        removeButton(path, () => {
          const nextFiles = { ...workspace.files };
          delete nextFiles[path];
          return save({ ...workspace, files: nextFiles });
        }),
      );
    }

    if (list.childElementCount === 0) {
      list.append(node('p', 'Empty folder', 'empty'));
    }
    list.append(commands);
  }

  return (folders, live, roles, settings) => {
    limits = settings ?? {};
    roleOptions = roles ?? [];
    drafts = folders;
    products = live;
    if (!folders.some((d) => d.name === name)) {
      home();
      return;
    }
    render();
  };
}
