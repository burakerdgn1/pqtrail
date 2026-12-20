export function skipToContent(
  event: { preventDefault: () => void },
  location: { hash: string },
  content: { focus: () => void } | null,
): void {
  event.preventDefault();
  content?.focus();
  void location.hash;
}
