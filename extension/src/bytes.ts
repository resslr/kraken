// TypeScript does not know these methods yet. Chrome 140 and Firefox 133 have them.
export function toB64(bytes: Uint8Array): string {
  return (bytes as Uint8Array & { toBase64(): string }).toBase64();
}

export function fromB64(text: string): Uint8Array<ArrayBuffer> {
  return (Uint8Array as typeof Uint8Array & { fromBase64(s: string): Uint8Array<ArrayBuffer> }).fromBase64(text);
}
