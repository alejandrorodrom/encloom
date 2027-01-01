/** Node's inspection hook; `Symbol.for` keeps this module free of `node:util`. */
const INSPECT_CUSTOM = Symbol.for("nodejs.util.inspect.custom");

type Inspect = (value: unknown, options?: unknown) => string;

/**
 * Seals a key pair: every own property of `target` becomes non-writable and
 * non-configurable, and `secrets` are added as non-enumerable properties.
 * Secrets stay readable by name and through destructuring, but `JSON.stringify`,
 * Node `util.inspect` / `console.log` (even with `showHidden`), `Object.keys`,
 * object spread and `structuredClone` only see the public part.
 * @param target Object holding the enumerable public part.
 * @param secrets Secret fields to attach.
 * @returns `target`, typed with both parts.
 */
export function attachSecrets<T extends object, S extends object>(
  target: T,
  secrets: S,
): T & S & { toJSON(): { [K in keyof T]: T[K] } } {
  const pair = target as T & S & Record<PropertyKey, unknown>;
  const publicView = (): Record<string, unknown> => {
    const view: Record<string, unknown> = {};
    for (const key of Object.keys(target)) {
      view[key] = pair[key];
    }
    return view;
  };

  for (const key of Object.keys(target)) {
    Object.defineProperty(pair, key, { writable: false, configurable: false });
  }
  for (const key of Object.keys(secrets)) {
    Object.defineProperty(pair, key, {
      value: secrets[key as keyof S],
      enumerable: false,
      writable: false,
      configurable: false,
    });
  }
  Object.defineProperty(pair, "toJSON", {
    value: publicView,
    enumerable: false,
    writable: false,
    configurable: false,
  });
  Object.defineProperty(pair, INSPECT_CUSTOM, {
    value: (_depth: number, options: unknown, inspect: Inspect) =>
      inspect(publicView(), options),
    enumerable: false,
    writable: false,
    configurable: false,
  });
  return pair as T & S & { toJSON(): { [K in keyof T]: T[K] } };
}
