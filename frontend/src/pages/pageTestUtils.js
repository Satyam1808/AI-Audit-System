import { act } from 'react';
import { createRoot } from 'react-dom/client';

globalThis.IS_REACT_ACT_ENVIRONMENT = true;

export async function mountPage(ui) {
  const container = document.createElement('div');
  document.body.appendChild(container);
  const root = createRoot(container);
  await act(async () => {
    root.render(ui);
    await Promise.resolve();
  });
  await settlePage();
  return {
    container,
    root,
    async unmount() {
      await act(async () => root.unmount());
      container.remove();
    },
  };
}

export async function settlePage() {
  await act(async () => {
    // Flush chained effects such as resolve run -> load project -> preview.
    for (let index = 0; index < 8; index += 1) await Promise.resolve();
  });
}

export function elementWithText(container, selector, text) {
  return Array.from(container.querySelectorAll(selector))
    .find((element) => element.textContent.includes(text));
}

export async function clickElement(element) {
  if (!element) throw new Error('Expected a clickable element.');
  await act(async () => {
    element.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
    await Promise.resolve();
  });
  await settlePage();
}

export async function changeInput(element, value) {
  if (!element) throw new Error('Expected an input element.');
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
  await act(async () => {
    setter.call(element, String(value));
    element.dispatchEvent(new Event('input', { bubbles: true }));
    element.dispatchEvent(new Event('change', { bubbles: true }));
    await Promise.resolve();
  });
  await settlePage();
}
