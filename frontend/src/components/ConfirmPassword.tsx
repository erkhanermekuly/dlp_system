import { useEffect, useState } from 'react';
import { api, setConfirmer } from '../services/api';
import { Button, Field, Input, Modal, Muted, Stack } from './ui';
import { tr } from '../services/i18n';

/**
 * The most sensitive actions need the password entered within the last minutes (OWASP ASVS 3.7.1). When the server
 * answers «подтвердите действие паролем», the console asks for it here and repeats the action.
 */
export function ConfirmPassword() {
  const [pending, setPending] = useState<((confirmed: boolean) => void) | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setConfirmer(
      () =>
        new Promise<boolean>((resolve) => {
          setError('');
          setPending(() => resolve);
        }),
    );
    return () => setConfirmer(null);
  }, []);

  if (!pending) return null;
  const finish = (confirmed: boolean) => {
    pending(confirmed);
    setPending(null);
  };
  return (
    <Modal
      title={tr("Подтвердите действие паролем")}
      onClose={() => finish(false)}
      onSubmit={async (target) => {
        const password = String(new FormData(target).get('password') ?? '');
        setBusy(true);
        try {
          await api('/auth/confirm', 'POST', { password });
          finish(true);
        } catch (problem) {
          setError((problem as Error).message);
        } finally {
          setBusy(false);
        }
      }}
      actions={
        <Button appearance="primary" type="submit" disabled={busy}>
          {tr("Подтвердить")}
        </Button>
      }
    >
      <Stack>
        <Muted>{tr("Это действие требует пароля, введённого не раньше чем 5 минут назад. После подтверждения оно выполнится.")}</Muted>
        <Field label={tr("Пароль")} required validationMessage={error || undefined}>
          <Input name="password" type="password" autoComplete="current-password" required />
        </Field>
      </Stack>
    </Modal>
  );
}
