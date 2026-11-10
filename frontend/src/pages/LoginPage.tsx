import { useState } from 'react';
import { Body1, Button, Caption1, Card, Field, Input, MessageBar, MessageBarBody, Title3, makeStyles, tokens } from '@fluentui/react-components';
import { ApiError, api, formValues, type Row } from '../services/api';

const useStyles = makeStyles({
  page: {
    minHeight: '100vh',
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    padding: tokens.spacingHorizontalL,
    backgroundColor: tokens.colorNeutralBackground3,
  },
  card: { width: '100%', maxWidth: '400px', padding: tokens.spacingHorizontalXXL, gap: tokens.spacingVerticalL, boxShadow: tokens.shadow16 },
  brand: { display: 'flex', alignItems: 'center', gap: tokens.spacingHorizontalM },
  logo: { width: '44px', height: '44px' },
  form: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalM },
  muted: { color: tokens.colorNeutralForeground3 },
});

/**
 * Sign-in. The form asks for the login and the password only; the code field appears as a second step
 * when the server says that this account has two-factor authentication turned on.
 */
export function LoginPage({ onSignedIn }: { onSignedIn: (user: Row) => void }) {
  const styles = useStyles();
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [needCode, setNeedCode] = useState(false);
  return (
    <div className={styles.page}>
      <Card className={styles.card}>
        <div className={styles.brand}>
          <img className={styles.logo} src="/brand/kaztbu-logo.png" alt="Логотип КазУТБ" />
          <div>
            <Title3 as="h1" style={{ margin: 0 }}>
              КазУТБ DLP
            </Title3>
            <div>
              <Caption1 className={styles.muted}>Центр защиты данных университета</Caption1>
            </div>
          </div>
        </div>
        <Body1>Войдите учётной записью администратора или сотрудника службы безопасности.</Body1>
        {error && (
          <MessageBar intent="error" role="alert">
            <MessageBarBody>{error}</MessageBarBody>
          </MessageBar>
        )}
        <form
          className={styles.form}
          onSubmit={async (event) => {
            event.preventDefault();
            setBusy(true);
            setError('');
            try {
              onSignedIn(await api<Row>('/auth/login', 'POST', formValues(event.currentTarget)));
            } catch (problem) {
              if (problem instanceof ApiError && problem.payload.mfa_required && !needCode) setNeedCode(true);
              else setError((problem as Error).message);
            } finally {
              setBusy(false);
            }
          }}
        >
          <Field label="Логин" required>
            <Input name="username" autoComplete="username" required autoFocus />
          </Field>
          <Field label="Пароль" required>
            <Input name="password" type="password" autoComplete="current-password" required />
          </Field>
          {needCode && (
            <Field label="Код подтверждения" required hint="Для этой учётной записи включена двухфакторная аутентификация: введите код из приложения-аутентификатора или резервный код.">
              <Input name="otp" autoComplete="one-time-code" maxLength={64} required autoFocus />
            </Field>
          )}
          <Button appearance="primary" type="submit" disabled={busy}>
            {busy ? 'Проверка…' : needCode ? 'Подтвердить и войти' : 'Войти в систему'}
          </Button>
        </form>
        <Caption1 className={styles.muted}>Доступ только для уполномоченных сотрудников. Действия записываются в журнал аудита.</Caption1>
      </Card>
    </div>
  );
}
