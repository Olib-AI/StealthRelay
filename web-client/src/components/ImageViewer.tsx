import { useEffect, useRef } from 'react';
import { X } from 'lucide-react';

/** A picture as large as the window allows. Escape, the button and a click beside it close it. */
function ImageViewer({ src, caption, onClose }: { src: string; caption?: string; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    const before = document.activeElement;
    if (!dialog.open) dialog.showModal();
    return () => {
      dialog.close();
      if (before instanceof HTMLElement && before.isConnected) before.focus();
    };
  }, []);

  return (
    <dialog
      ref={ref}
      aria-label="Photo"
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
      onClick={(event) => {
        if (!(event.target instanceof HTMLImageElement)) onClose();
      }}
      className="fixed inset-0 m-0 h-dvh max-h-none w-screen max-w-none bg-media p-0 text-on-media"
    >
      <div className="animate-appear flex h-full flex-col items-center justify-center gap-4 p-4 md:p-10">
        <button
          type="button"
          aria-label="Close"
          title="Close"
          className="absolute top-[max(12px,env(safe-area-inset-top))] right-3 flex size-11 items-center justify-center rounded-full bg-media-control"
        >
          <X aria-hidden className="size-5" />
        </button>
        <img src={src} alt={caption ?? 'Photo'} className="min-h-0 max-w-full rounded-md object-contain" />
        {caption && <p className="max-w-[70ch] text-center text-body break-words">{caption}</p>}
      </div>
    </dialog>
  );
}

export default ImageViewer;
