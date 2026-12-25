import type { DialogFieldSpec, IconName } from './types.js';

const ICON_SHAPES: Record<IconName, string> = {
  folder:
    '<rect x="2" y="4" width="9.2" height="5.2" rx="2.2"/><rect x="2" y="6.8" width="20" height="13.2" rx="2.8"/>',
  file:
    '<rect x="4" y="2" width="16" height="20" rx="2.5"/><rect x="7" y="10" width="10" height="2" rx="1" data-cutout="1"/><rect x="7" y="14" width="6.5" height="2" rx="1" data-cutout="1"/>',
  users:
    '<circle cx="12" cy="7.2" r="4.4"/><rect x="4.2" y="13.6" width="15.6" height="8.2" rx="4.1"/>',
  log:
    '<rect x="2" y="4" width="20" height="16" rx="2.5"/><polygon points="6.5,9 11,12 6.5,15 6.5,13.4 8.6,12 6.5,10.6" data-cutout="1"/><rect x="12" y="13.2" width="5.5" height="2" rx="1" data-cutout="1"/>',
  exit:
    '<rect x="3" y="4" width="9" height="16" rx="2.2"/><rect x="5.6" y="6.8" width="6.4" height="10.4" rx="1.2" data-cutout="1"/><rect x="9.5" y="10.6" width="7.2" height="2.8" rx="1.2"/><polygon points="15.5,7.4 21.2,12 15.5,16.6"/>',
  plus:
    '<rect x="10.4" y="3.5" width="3.2" height="17" rx="1.6"/><rect x="3.5" y="10.4" width="17" height="3.2" rx="1.6"/>',
  upload:
    '<polygon points="12,3 6.5,9.5 17.5,9.5"/><rect x="10.4" y="9" width="3.2" height="7" rx="1"/><rect x="4" y="18" width="16" height="2.8" rx="1.4"/>',
  back:
    '<polygon points="15.5,5.5 8.5,12 15.5,18.5 17,17 11.5,12 17,7"/>',
  remove:
    '<rect x="4" y="4.5" width="16" height="3.2" rx="1.6"/><rect x="6" y="9" width="12" height="12" rx="2.6"/>',
  next:
    '<polygon points="8.5,5.5 15.5,12 8.5,18.5 7,17 12.5,12 7,7"/>',
  code:
    '<circle cx="7.5" cy="12" r="6"/><circle cx="6.8" cy="12" r="2.3" data-cutout="1"/><rect x="11" y="10" width="11.5" height="4" rx="2"/><rect x="15.2" y="12.5" width="3.2" height="5" rx="1.4"/><rect x="19" y="12.5" width="3.2" height="4.2" rx="1.4"/>',
};

export function el<T extends HTMLElement = HTMLElement>(id: string): T {
  const element = document.getElementById(id);
  if (!element) {
    throw new Error(`Missing required element #${id}`);
  }
  return element as T;
}

export function icon(name: IconName): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('class', 'si');
  svg.innerHTML = ICON_SHAPES[name];
  return svg;
}

export function node<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  text: string,
  cls = '',
): HTMLElementTagNameMap[K] {
  const element = document.createElement(tag);
  element.textContent = text;
  element.className = cls;
  return element;
}

export function fmtBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1_048_576) {
    return `${(bytes / 1024).toFixed(1)} KiB`;
  }
  return `${(bytes / 1_048_576).toFixed(2)} MiB`;
}

export function run(
  fn: (event: Event) => Promise<unknown> | unknown,
): (event: Event) => Promise<void> {
  return async (event: Event): Promise<void> => {
    event.preventDefault();
    const status = el('status');
    status.textContent = '';
    try {
      await fn(event);
    } catch (err) {
      if (err instanceof Error && err.name !== 'AbortError') {
        status.textContent = err.message;
      }
    }
  };
}

export function button(
  text: string,
  fn: (event: Event) => Promise<unknown> | unknown,
  symbol: IconName | null = null,
  cls = '',
): HTMLButtonElement {
  const btn = node('button', text, cls);
  btn.type = 'button';
  if (symbol) {
    btn.prepend(icon(symbol));
  }
  btn.onclick = run(fn);
  return btn;
}

export function row(
  parent: HTMLElement,
  ...children: Array<Node | string>
): HTMLElement {
  const article = document.createElement('article');
  for (const child of children) {
    article.append(typeof child === 'string' ? node('span', child) : child);
  }
  parent.append(article);
  return article;
}

type DialogInputElement =
  | HTMLInputElement
  | HTMLTextAreaElement
  | HTMLSelectElement;

export type DialogSubmit = (
  values: Record<string, string>,
  inputs: Record<string, DialogInputElement>,
) => Promise<unknown> | unknown;

export function dialog(
  title: string,
  fields: DialogFieldSpec[],
  submit: DialogSubmit | null,
  label = 'Save',
): void {
  el('caption').textContent = title;
  el('problem').textContent = '';
  const fieldsContainer = el('fields');
  fieldsContainer.replaceChildren();

  const inputs: Record<string, DialogInputElement> = {};

  for (const [key, caption, value, options, extra] of fields) {
    const wrapper = node('label', caption);
    const isSelect = Array.isArray(options);

    let input: DialogInputElement;
    if (options === 'text') {
      input = document.createElement('textarea');
    } else if (isSelect) {
      const select = document.createElement('select');
      for (const opt of options) {
        const optionEl = Array.isArray(opt)
          ? new Option(opt[1], opt[0])
          : new Option(opt, opt);
        select.append(optionEl);
      }
      input = select;
    } else {
      input = document.createElement('input');
    }

    input.value = value;
    input.required = extra?.required ?? (options !== 'text' && !extra?.optional);
    if (
      extra?.placeholder &&
      (input instanceof HTMLInputElement ||
        input instanceof HTMLTextAreaElement)
    ) {
      input.placeholder = extra.placeholder;
    }
    input.name = key;
    inputs[key] = input;
    wrapper.append(input);
    fieldsContainer.append(wrapper);
  }

  const applyBtn = el<HTMLButtonElement>('apply');
  applyBtn.hidden = !submit;
  applyBtn.textContent = label;

  const modal = el<HTMLDialogElement>('modal');
  el<HTMLFormElement>('editor').onsubmit = async (event: SubmitEvent) => {
    event.preventDefault();
    if (!submit) {
      return;
    }
    applyBtn.disabled = true;
    try {
      const values = Object.fromEntries(
        Object.entries(inputs).map(([k, i]) => [k, i.value]),
      );
      await submit(values, inputs);
      modal.close();
    } catch (err) {
      el('problem').textContent =
        err instanceof Error ? err.message : String(err);
    } finally {
      applyBtn.disabled = false;
    }
  };

  modal.showModal();
  const firstInput = Object.values(inputs)[0];
  firstInput?.focus();
}

export function initControls(): void {
  el('cancel').onclick = () => el<HTMLDialogElement>('modal').close();
  const iconButtons = document.querySelectorAll<HTMLElement>('[data-icon]');
  for (const b of iconButtons) {
    const name = b.dataset.icon as IconName | undefined;
    if (name && name in ICON_SHAPES) {
      b.prepend(icon(name));
    }
  }
}
