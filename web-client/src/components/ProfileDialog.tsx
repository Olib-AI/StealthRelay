import { useId, useState } from 'react';
import { Check } from 'lucide-react';
import { AVATAR_EMOJIS } from '../protocol/constants.ts';
import { usePoolStore, type UserProfile } from '../stores/pool.ts';
import { transport } from '../transport/websocket.ts';
import { Button } from '../ui/Button.tsx';
import { Dialog } from '../ui/Dialog.tsx';
import { cx } from '../ui/cx.ts';
import { FIELD, FIELD_LABEL } from '../ui/field.ts';
import Avatar from './Avatar.tsx';

const COLOR_NAMES = ['Blue', 'Green', 'Orange', 'Teal', 'Pink', 'Cyan', 'Yellow', 'Red'] as const;

/** Who someone is in a pool: the app's Edit Profile. */
function ProfileDialog({ onClose }: { onClose: () => void }) {
  const [profile, setProfile] = useState<UserProfile>(usePoolStore.getState().userProfile);
  const nameId = useId();
  const displayName = profile.displayName.trim();
  const change = (part: Partial<UserProfile>) => setProfile((current) => ({ ...current, ...part }));

  function handleSave() {
    if (displayName.length === 0) return;
    usePoolStore.getState().setUserProfile({ ...profile, displayName });
    transport.updateProfile();
    onClose();
  }

  return (
    <Dialog
      title="Edit Profile"
      onClose={onClose}
      footer={
        <>
          <Button kind="secondary" onClick={onClose}>Cancel</Button>
          <Button type="submit" form={`${nameId}-form`} disabled={displayName.length === 0}>Save</Button>
        </>
      }
    >
      <form id={`${nameId}-form`} className="space-y-5" onSubmit={(event) => { event.preventDefault(); handleSave(); }}>
        <div className="flex items-end gap-4">
          <Avatar emoji={profile.avatarEmoji} colorIndex={profile.avatarColorIndex} size="lg" />
          <div className="min-w-0 flex-1">
            <label htmlFor={nameId} className={FIELD_LABEL}>Display Name</label>
            <input
              id={nameId}
              type="text"
              value={profile.displayName}
              maxLength={32}
              autoComplete="off"
              placeholder="Enter your name"
              onChange={(event) => change({ displayName: event.target.value })}
              className={cx(FIELD, 'h-11')}
            />
          </div>
        </div>
        <fieldset>
          <legend className={FIELD_LABEL}>Avatar Emoji</legend>
          <div className="grid grid-cols-8">
            {AVATAR_EMOJIS.map((emoji) => (
              <button
                key={emoji}
                type="button"
                aria-label={emoji}
                aria-pressed={emoji === profile.avatarEmoji}
                onClick={() => change({ avatarEmoji: emoji })}
                className={cx(
                  'flex h-11 items-center justify-center rounded-md border text-[22px] leading-none lg:h-10',
                  emoji === profile.avatarEmoji ? 'tint-accent border-accent' : 'border-transparent hover:bg-surface-secondary',
                )}
              >
                {emoji}
              </button>
            ))}
          </div>
        </fieldset>
        <fieldset>
          <legend className={FIELD_LABEL}>Avatar Color</legend>
          <div className="grid grid-cols-8">
            {COLOR_NAMES.map((colorName, index) => (
              <button
                key={colorName}
                type="button"
                aria-label={colorName}
                aria-pressed={index === profile.avatarColorIndex}
                title={colorName}
                onClick={() => change({ avatarColorIndex: index })}
                className="flex h-11 items-center justify-center rounded-md hover:bg-surface-secondary lg:h-10"
              >
                <span className="flex size-7 items-center justify-center rounded-full" style={{ backgroundColor: `var(--avatar-${index})` }}>
                  {index === profile.avatarColorIndex && <Check aria-hidden strokeWidth={3} className="size-4" style={{ color: 'var(--avatar-check)' }} />}
                </span>
              </button>
            ))}
          </div>
        </fieldset>
        <p className="text-small text-secondary">Other members of the pool see your name and avatar.</p>
      </form>
    </Dialog>
  );
}

export default ProfileDialog;
