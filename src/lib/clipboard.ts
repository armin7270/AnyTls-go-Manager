// Copy that also works on plain HTTP (1.2.50): navigator.clipboard only
// exists in secure contexts, and the panel is often opened by IP over
// HTTP before SSL is active — same class of bug as crypto.randomUUID
// in 1.2.49. Fallback: readonly textarea + execCommand('copy'), with
// the boolean result honoured (mobile browsers can return false).
export interface ClipboardDeps {
  clipboardWriteText?: ((text: string) => Promise<void>) | null;
  doc?: Document;
}

export async function copyTextToClipboard(text: string, deps: ClipboardDeps = {}): Promise<void> {
  const writeText =
    deps.clipboardWriteText !== undefined
      ? deps.clipboardWriteText
      : typeof navigator !== 'undefined' && navigator.clipboard?.writeText
        ? navigator.clipboard.writeText.bind(navigator.clipboard)
        : null;
  if (writeText) {
    try {
      await writeText(text);
      return;
    } catch {
      // Permission denied / not focused: fall through to the textarea path.
    }
  }
  const doc = deps.doc ?? document;
  const ta = doc.createElement('textarea');
  ta.value = text;
  ta.readOnly = true;
  ta.setAttribute('readonly', '');
  // Keep it in the viewport (iOS refuses to select off-screen/hidden
  // fields) but invisible and non-interactive.
  ta.style.position = 'fixed';
  ta.style.top = '0';
  ta.style.insetInlineStart = '0';
  ta.style.width = '1px';
  ta.style.height = '1px';
  ta.style.opacity = '0';
  ta.style.pointerEvents = 'none';
  doc.body.appendChild(ta);
  try {
    ta.focus({ preventScroll: true });
    ta.select();
    try {
      ta.setSelectionRange(0, text.length);
    } catch {
      /* older engines: select() already did it */
    }
    const ok = doc.execCommand('copy');
    if (!ok) throw new Error('copy command rejected');
  } finally {
    ta.remove();
  }
}
