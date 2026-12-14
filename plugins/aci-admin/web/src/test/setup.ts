import '@testing-library/jest-dom/vitest';
import { afterEach, vi } from 'vitest';
import { cleanup } from '@testing-library/react';

// uPlot draws on <canvas>, which jsdom lacks; charts are covered by their text alternative.
vi.mock('uplot', () => {
  class FakeUPlot {
    root: HTMLElement;
    constructor(_opts: unknown, _data: unknown, target: HTMLElement) {
      this.root = document.createElement('div');
      this.root.setAttribute('data-testid', 'uplot');
      target.appendChild(this.root);
    }
    setData(): void {}
    setSize(): void {}
    destroy(): void {
      this.root.remove();
    }
  }
  return { default: FakeUPlot };
});

if (!window.matchMedia) {
  Object.defineProperty(window, 'matchMedia', {
    value: (query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addEventListener: () => {},
      removeEventListener: () => {},
      addListener: () => {},
      removeListener: () => {},
      dispatchEvent: () => false,
    }),
  });
}

if (!('ResizeObserver' in window)) {
  class RO {
    observe(): void {}
    unobserve(): void {}
    disconnect(): void {}
  }
  Object.defineProperty(window, 'ResizeObserver', { value: RO });
}

// jsdom's <dialog> lacks showModal/close
if (typeof HTMLDialogElement !== 'undefined' && !HTMLDialogElement.prototype.showModal) {
  HTMLDialogElement.prototype.showModal = function showModal(this: HTMLDialogElement) {
    this.setAttribute('open', '');
  };
  HTMLDialogElement.prototype.close = function close(this: HTMLDialogElement) {
    this.removeAttribute('open');
    this.dispatchEvent(new Event('close'));
  };
}

afterEach(() => {
  cleanup();
  sessionStorage.clear();
  localStorage.clear();
});
