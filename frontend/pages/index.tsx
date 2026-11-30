import { useCallback, useEffect, useRef, useState } from 'react';

const API = '/api';

interface FileMeta {
  id: number;
  filename: string;
  size: number;
  sha256: string;
  uploaded_at: string | null;
  scan_status: 'clean' | 'infected' | 'error' | 'pending';
  scan_engine: string | null;
  scan_details: string | null;
  quarantined: boolean;
  download_count: number;
}

type Msg = { kind: 'ok' | 'bad'; text: string } | null;

async function sha256Hex(file: File): Promise<string | null> {
  // crypto.subtle only exists in secure contexts (https or localhost)
  if (!globalThis.crypto?.subtle) return null;
  const digest = await crypto.subtle.digest('SHA-256', await file.arrayBuffer());
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function fmtSize(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 ** 2).toFixed(1)} MB`;
}

export default function Home() {
  const [files, setFiles] = useState<FileMeta[]>([]);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Msg>(null);
  const [over, setOver] = useState(false);
  const input = useRef<HTMLInputElement>(null);

  const refresh = useCallback(async () => {
    try {
      const r = await fetch(`${API}/files`);
      if (r.ok) setFiles(await r.json());
    } catch (e) {
      setMsg({ kind: 'bad', text: `Backend unreachable: ${e}` });
    }
  }, []);

  useEffect(() => { refresh(); }, [refresh]);

  async function upload(file: File) {
    setBusy(true);
    setMsg(null);
    try {
      const data = new FormData();
      data.append('file', file);
      const hash = await sha256Hex(file);
      if (hash) data.append('expected_sha256', hash);
      const r = await fetch(`${API}/upload`, { method: 'POST', body: data });
      const body = await r.json();
      if (!r.ok) setMsg({ kind: 'bad', text: `Upload rejected: ${body.detail}` });
      else if (body.quarantined) setMsg({ kind: 'bad', text: `Threat detected in ${body.filename} (${body.scan_engine}): ${body.scan_details}. File quarantined.` });
      else setMsg({ kind: 'ok', text: `${body.filename} uploaded${hash ? ' and integrity verified' : ''}. SHA-256 ${body.sha256}` });
    } catch (e) {
      setMsg({ kind: 'bad', text: `Upload failed: ${e}` });
    } finally {
      setBusy(false);
      if (input.current) input.current.value = '';
      refresh();
    }
  }

  async function verify(f: FileMeta) {
    const r = await fetch(`${API}/files/${f.id}/verify`, { method: 'POST' });
    const body = await r.json();
    setMsg(body.intact
      ? { kind: 'ok', text: `${f.filename}: integrity OK` }
      : { kind: 'bad', text: `${f.filename}: INTEGRITY FAILURE (${body.detail ?? 'hash mismatch'})` });
    refresh();
  }

  async function remove(f: FileMeta) {
    if (!confirm(`Delete ${f.filename}?`)) return;
    await fetch(`${API}/files/${f.id}`, { method: 'DELETE' });
    refresh();
  }

  return (
    <main>
      <h1>Secure File Transfer</h1>
      <p className="sub">Uploads are hash-verified and scanned (hash blocklist, YARA, ClamAV) before they can be downloaded.</p>

      <section className="panel">
        <div
          className={`drop${over ? ' over' : ''}`}
          onClick={() => input.current?.click()}
          onDragOver={(e) => { e.preventDefault(); setOver(true); }}
          onDragLeave={() => setOver(false)}
          onDrop={(e) => { e.preventDefault(); setOver(false); if (e.dataTransfer.files[0]) upload(e.dataTransfer.files[0]); }}
        >
          {busy ? 'Uploading and scanning…' : 'Drop a file here or click to choose'}
          <input
            ref={input}
            type="file"
            data-testid="file-input"
            hidden
            onChange={(e) => e.target.files?.[0] && upload(e.target.files[0])}
          />
        </div>
        {msg && <div className={`msg ${msg.kind}`}>{msg.text}</div>}
      </section>

      <section className="panel">
        {files.length === 0 ? <p className="sub">No files yet.</p> : (
          <table>
            <thead>
              <tr><th>File</th><th>Size</th><th>Scan</th><th>SHA-256</th><th>Downloads</th><th></th></tr>
            </thead>
            <tbody>
              {files.map((f) => (
                <tr key={f.id}>
                  <td>{f.filename}<div className="mono">{f.uploaded_at?.replace('T', ' ').slice(0, 19)}</div></td>
                  <td>{fmtSize(f.size)}</td>
                  <td>
                    <span className={`badge ${f.scan_status}`}>{f.quarantined ? 'quarantined' : f.scan_status}</span>
                    {f.scan_details && <div className="mono">{f.scan_details}</div>}
                  </td>
                  <td className="mono" title={f.sha256}>{f.sha256.slice(0, 16)}…</td>
                  <td>{f.download_count}</td>
                  <td>
                    <div className="actions">
                      {!f.quarantined && <a href={`${API}/download/${f.id}`}><button>Download</button></a>}
                      <button className="ghost" onClick={() => verify(f)}>Verify</button>
                      <button className="ghost" onClick={() => remove(f)}>Delete</button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </main>
  );
}
