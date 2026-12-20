import { useCallback, useState } from 'react';

type Status = 'idle' | 'hashing' | 'done' | 'failed';

const toBase64 = (buffer: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)));

export function useFileIntegrity() {
  const [status, setStatus] = useState<Status>('idle');
  const [integrity, setIntegrity] = useState<string | null>(null);

  const compute = useCallback(async (file: File) => {
    setStatus('hashing');
    try {
      const digest = await window.crypto.subtle.digest('SHA-384', await file.arrayBuffer());
      setIntegrity(`sha384-${toBase64(digest)}`);
      setStatus('done');
    } catch {
      setStatus('failed');
    }
  }, []);

  return { status, integrity, compute };
}

export function IntegrityBadge({ file }: { file: File }) {
  const { status, integrity, compute } = useFileIntegrity();
  return (
    <button type="button" disabled={status === 'hashing'} onClick={() => compute(file)}>
      {status === 'done' ? <code>{integrity}</code> : <>Compute sha384 digest(file)</>}
    </button>
  );
}
