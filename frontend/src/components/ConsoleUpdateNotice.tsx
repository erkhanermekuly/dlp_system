import { useState } from 'react';
import { Button, Modal, Tooltip } from 'antd';
import { tr } from '../services/i18n';
import { Icon } from './icons';
import './console-update.css';

export function ConsoleUpdateNotice({ build }: { build: string }) {
  const [open, setOpen] = useState(true);
  const close = () => setOpen(false);

  return (
    <>
      <Tooltip title={tr("Обновление консоли")}>
        <Button
          type="text"
          className="dlp-console-update-trigger"
          aria-label={tr("Обновление консоли")}
          aria-haspopup="dialog"
          aria-expanded={open}
          icon={<Icon name="refresh" />}
          onClick={() => setOpen(true)}
        />
      </Tooltip>
      <Modal
        open={open}
        centered
        width={476}
        className="dlp-console-update"
        mask={{ closable: false }}
        closable={{ 'aria-label': tr("Закрыть") }}
        onCancel={close}
        title={
          <>
            <span className="dlp-console-update-icon" aria-hidden>
              <Icon name="check_circle" />
            </span>
            <h2 className="dlp-console-update-title">{tr("Консоль обновлена")}</h2>
          </>
        }
        footer={
          <div className="dlp-console-update-actions">
            <Button size="large" onClick={close}>{tr("Позже")}</Button>
            <Button size="large" type="primary" icon={<Icon name="refresh" />} onClick={() => window.location.reload()}>
              {tr("Обновить страницу")}
            </Button>
          </div>
        }
      >
        <p className="dlp-console-update-description">{tr("Перезагрузите страницу, чтобы открыть новую версию.")}</p>
        <dl className="dlp-console-update-build">
          <dt>{tr("Новая сборка")}</dt>
          <dd><code>{build}</code></dd>
        </dl>
      </Modal>
    </>
  );
}
