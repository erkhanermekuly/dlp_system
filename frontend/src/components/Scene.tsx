import type { ReactNode } from 'react';
import { Icon, type IconName } from './icons';

type Artwork = 'employee' | 'offline' | 'roles' | 'quarantine' | 'secure' | 'drive' | 'alerts' | 'mail';

export function Scene({ art, children }: { art: Artwork; children: ReactNode }) {
  return (
    <div className="scene-split">
      <div className={'dlp-scene art-' + art} aria-hidden />
      <div className="scene-info">{children}</div>
    </div>
  );
}

export function Fact({ icon, label, children }: { icon: IconName; label?: string; children: ReactNode }) {
  return (
    <div className="scene-fact">
      <Icon name={icon} aria-hidden />
      <div>{label && <small>{label}</small>}<div>{children}</div></div>
    </div>
  );
}
