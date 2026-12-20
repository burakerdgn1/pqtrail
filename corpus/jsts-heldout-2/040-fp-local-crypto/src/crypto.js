export function createHash(kind) {
  let value = 0;
  return {
    update(text) {
      value += text.length + kind.length;
      return this;
    },
    digest: () => String(value),
  };
}

export const subtle = { digest: (name, data) => `${name}:${data.length}` };
