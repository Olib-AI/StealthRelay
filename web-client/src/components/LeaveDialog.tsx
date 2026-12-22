import { transport } from '../transport/websocket.ts';
import { Button } from '../ui/Button.tsx';
import { Dialog } from '../ui/Dialog.tsx';

function LeaveDialog({ onClose }: { onClose: () => void }) {
  return (
    <Dialog
      title="Leave this pool?"
      size="small"
      onClose={onClose}
      closesOnOutsideClick
      footer={
        <>
          <Button kind="secondary" onClick={onClose}>Cancel</Button>
          <Button kind="destructive" onClick={() => transport.disconnect()}>Leave Pool</Button>
        </>
      }
    >
      <p className="text-body text-secondary">You'll need a new invitation to join again. The chat is removed from this page.</p>
    </Dialog>
  );
}

export default LeaveDialog;
