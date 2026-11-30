import type { HTMLAttributes } from 'react';
import { symbols, type SymbolName } from './symbols';

export type IconName = SymbolName;

export interface IconProps extends HTMLAttributes<HTMLSpanElement> {
  name: IconName;
  /** The filled picture, where the symbol has one: the open section, the sign of a state. */
  filled?: boolean;
  /** Turns for as long as something is going on. */
  spin?: boolean;
}

/**
 * A Fluent System Icon (Microsoft's Fluent 2), drawn by the console itself: it takes the colour of the text around it
 * and its size from the styles (app.css, «Icons»). Without a name of its own it is decoration and is hidden from a
 * screen reader: the caption or the label of the button names the control.
 */
export function Icon({ name, filled, spin, className, 'aria-label': label, 'aria-hidden': hidden, ...rest }: IconProps) {
  const outlines: readonly string[] = symbols[name];
  const named = label !== undefined && hidden !== true;
  return (
    <span
      {...rest}
      role={named ? 'img' : undefined}
      aria-label={named ? label : undefined}
      aria-hidden={named ? undefined : true}
      className={['dlp-icon', spin && 'is-turning', className].filter(Boolean).join(' ')}
      data-symbol={name}
    >
      <svg viewBox="0 0 20 20" focusable="false" aria-hidden="true">
        <path d={(filled && outlines[1]) || outlines[0]} />
      </svg>
    </span>
  );
}

const close = <Icon name="close" />;
const busy = <Icon name="progress_activity" spin />;

/** What Ant Design draws by itself (the cross of a window, the arrow of a list, the sign of a message), as Fluent icons. */
export const builtIn = {
  alert: {
    successIcon: <Icon name="check_circle" filled />,
    infoIcon: <Icon name="info" filled />,
    warningIcon: <Icon name="warning" filled />,
    errorIcon: <Icon name="error" filled />,
    closeIcon: close,
  },
  button: { loadingIcon: busy },
  drawer: { closeIcon: close },
  modal: { closeIcon: close },
  notification: { closeIcon: close },
  select: {
    suffixIcon: <Icon name="arrow_drop_down" />,
    clearIcon: <Icon name="cancel" filled />,
    menuItemSelectedIcon: <Icon name="check" />,
    removeIcon: close,
    loadingIcon: busy,
  },
  tabs: { moreIcon: <Icon name="more_horiz" /> },
};

/** The sign of a message that appears in the corner, by what the message tells. */
export const stateIcon = {
  success: <Icon name="check_circle" filled className="is-success" />,
  info: <Icon name="info" filled className="is-info" />,
  warning: <Icon name="warning" filled className="is-warning" />,
  error: <Icon name="error" filled className="is-error" />,
};
