// Exports and restores must see both storage keys at the same point in the write order.
let pending: Promise<unknown> = Promise.resolve();

export function serializeSettings<T>(operation: () => Promise<T>): Promise<T> {
  const result = pending.then(operation);
  pending = result.catch(() => undefined);
  return result;
}
