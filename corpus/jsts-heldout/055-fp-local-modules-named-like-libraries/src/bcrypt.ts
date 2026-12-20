export const hash = (value: string, rounds: number) => `${'*'.repeat(value.length)}:${rounds}`;
export const compare = (a: string, b: string) => a.length === b.length;
