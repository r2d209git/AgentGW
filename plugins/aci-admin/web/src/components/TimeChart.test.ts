import { isSparse } from './TimeChart';
import { SEVERITY_LABEL } from '../pages/EventsPage';

describe('isSparse', () => {
  test('short series keep their markers', () => {
    expect(isSparse([1, 2, 3])).toBe(true);
  });

  test('a long, mostly filled series drops markers', () => {
    expect(isSparse(Array.from({ length: 120 }, (_, i) => i))).toBe(false);
  });

  test('a long series of isolated values keeps markers so they stay visible', () => {
    const ys = Array.from({ length: 120 }, (_, i) => (i % 10 === 0 ? 5 : null));
    expect(isSparse(ys)).toBe(true);
  });
});

describe('SEVERITY_LABEL', () => {
  test('uses the severities the gateway emits (warning, not warn)', () => {
    expect(Object.keys(SEVERITY_LABEL)).toEqual(['info', 'warning', 'error', 'critical']);
  });
});
