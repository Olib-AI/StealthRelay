import { useState } from 'react';
import { disableNotifications, isNotificationEnabled, isNotificationSupported, requestNotificationPermission } from '../hooks/useNotifications.ts';
import { useTheme } from '../hooks/useTheme.ts';
import { CALLS_ENABLED, GAMES_ENABLED } from '../protocol/features.ts';
import { usePoolStore } from '../stores/pool.ts';
import Avatar from '../components/Avatar.tsx';
import { Group, GroupRow, IconTile } from '../ui/Group.tsx';
import { Segments } from '../ui/Segments.tsx';
import { Switch } from '../ui/Switch.tsx';
import { AutoIcon, BellIcon, BrushIcon, DesktopIcon, MoonIcon, ShieldIcon, SunIcon } from '../ui/icons.tsx';

const APPEARANCES = [
  { value: 'light', label: 'Light', icon: SunIcon },
  { value: 'system', label: 'Auto', icon: AutoIcon },
  { value: 'dark', label: 'Dark', icon: MoonIcon },
] as const;

function SettingsView({ onEditProfile }: { onEditProfile: () => void }) {
  const profile = usePoolStore((s) => s.userProfile);
  const { theme, setTheme } = useTheme();
  const [notificationsOn, setNotificationsOn] = useState(isNotificationEnabled);
  const [isRefused, setIsRefused] = useState(false);

  async function handleNotifications(isOn: boolean) {
    if (!isOn) {
      disableNotifications();
      setNotificationsOn(false);
      return;
    }
    const granted = await requestNotificationPermission();
    setNotificationsOn(granted);
    setIsRefused(!granted);
  }

  return (
    <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-4 py-4">
      <div className="mx-auto max-w-[640px] space-y-5">
        <Group title="Profile" isSetting>
          <GroupRow
            leading={<Avatar emoji={profile.avatarEmoji} colorIndex={profile.avatarColorIndex} size="sm" />}
            title={<span className="truncate">{profile.displayName}</span>}
            detail="Edit Profile"
            hasChevron
            onClick={onEditProfile}
          />
        </Group>

        <Group title="Appearance" isSetting footer="Auto follows this device.">
          <GroupRow
            leading={<IconTile icon={BrushIcon} />}
            title="Appearance"
            trailing={<Segments label="Appearance" options={APPEARANCES} value={theme} onChange={setTheme} isCompact />}
          />
        </Group>

        {isNotificationSupported() && (
          <Group
            title="Notifications"
            isSetting
            footer={isRefused ? <span className="text-danger">This browser doesn't allow notifications from this page.</span> : 'They only say that a message arrived, not from whom or what it says.'}
          >
            <GroupRow
              leading={<IconTile icon={BellIcon} />}
              title="Notifications"
              trailing={<Switch label="Notifications" isOn={notificationsOn} onChange={(isOn) => void handleNotifications(isOn)} />}
            />
          </Group>
        )}

        <Group title="About" isSetting>
          <GroupRow
            leading={<IconTile icon={ShieldIcon} />}
            title="End-to-end encrypted"
            detail="Messages are encrypted on this page before they're sent, so the relay can't read them. This page comes from whoever hosts it, so use a copy you trust."
          />
          {!CALLS_ENABLED && !GAMES_ENABLED && (
            <GroupRow
              leading={<IconTile icon={DesktopIcon} tone="neutral" />}
              title="On the web"
              detail="Calls and games aren't available on the web yet. Use the StealthOS app for them."
            />
          )}
        </Group>
      </div>
    </div>
  );
}

export default SettingsView;
