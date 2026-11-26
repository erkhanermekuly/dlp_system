import { expect, test, type Locator, type Page } from '@playwright/test';
import { capture, choose, fakeMailServer, open, signIn, watchErrors } from './helpers';

const toast = (page: Page, text: string): Locator => page.locator('.ant-notification-notice').filter({ hasText: text });

/**
 * «Почтовые сервисы»: the security officer picks the mail service the system sends its own letters through (the acts
 * about incidents, the warnings). A service of the Internet comes with its server and with what has to be done on its
 * side; the mail server of the organisation is named by hand and may take letters without a login. The test letter
 * tells whether the connection works — here it goes to a mail server of the scenario, never to a real one.
 */
test('mail services: a service is connected, proved by a test letter and disconnected', async ({ page }) => {
  const errors = watchErrors(page);
  const mail = await fakeMailServer();
  await signIn(page);
  const setting = async () => (await page.request.get('/api/v1/settings/mail-server')).json();
  const sheet = page.locator('.ant-drawer').filter({ hasText: 'Что сделать в сервисе' });
  const service = (name: string) => page.locator('.dlp-service').filter({ hasText: name });
  try {
    await open(page, 'Почтовые сервисы');
    await expect(page.getByText('Почтовый сервис не подключён')).toBeVisible();
    for (const name of ['Свой почтовый сервер', 'Gmail и Google Workspace', 'Microsoft 365', 'Яндекс 360 и Яндекс Почта', 'Mail.ru и VK WorkSpace', 'Другой почтовый сервис'])
      await expect(service(name)).toBeVisible();
    await capture(page, 'mailservices');

    // A service of the Internet: its server is known, its steps are told, the password is the one made for programs.
    await service('Gmail и Google Workspace').click();
    await expect(sheet.getByText('Сервер: smtp.gmail.com, порт 587, STARTTLS')).toBeVisible();
    await expect(sheet.getByText('myaccount.google.com/apppasswords', { exact: false })).toBeVisible();
    await sheet.getByLabel('Адрес ящика').fill('ib.officer@gmail.com');
    // Without the password nothing is saved.
    await sheet.getByRole('button', { name: 'Подключить и проверить' }).click();
    await expect(toast(page, 'Заполните поле «Пароль приложения»')).toBeVisible();
    expect((await setting()).host).toBe('');
    // Here the server is pointed at a port nobody listens on, so that nothing of the scenario reaches Google.
    await sheet.getByLabel('Пароль приложения').fill('abcd efgh ijkl mnop');
    await sheet.getByRole('button', { name: 'Изменить', exact: true }).click();
    await sheet.getByLabel('Сервер (SMTP)').fill('127.0.0.1');
    await sheet.getByLabel('Порт').fill('1');
    await sheet.getByRole('button', { name: 'Подключить и проверить' }).click();
    await expect(sheet.getByText('Письмо не отправлено')).toBeVisible();
    await expect(sheet).toContainText('не отвечает');
    let stored = await setting();
    expect([stored.service, stored.from, stored.username, stored.recipients, stored.password_set, stored.security]).toEqual([
      'google',
      'ib.officer@gmail.com',
      'ib.officer@gmail.com',
      ['ib.officer@gmail.com'],
      true,
      'starttls',
    ]);
    await capture(page, 'mailservices-google');
    await sheet.getByRole('button', { name: 'Закрыть' }).click();
    // The page names the connected service, and its card is the chosen one.
    const now = page.locator('section.dlp-panel').filter({ hasText: 'Подключено' }).first();
    await expect(now).toContainText('Gmail и Google Workspace');
    await expect(now).toContainText('ib.officer@gmail.com');
    await expect(page.locator('.dlp-service.is-on')).toContainText('Gmail и Google Workspace');

    // The mail server of the organisation, which takes the letters of the DLP server without a login.
    await service('Свой почтовый сервер').click();
    await sheet.getByLabel('Адрес ящика').fill('dlp@kaztbu.edu.kz');
    await sheet.getByLabel('Получатели писем').fill('ib.specialist@kaztbu.edu.kz\nib.head@kaztbu.edu.kz');
    await sheet.getByLabel('Сервер (SMTP)').fill('127.0.0.1');
    await choose(sheet.getByLabel('Шифрование'), 'Без шифрования');
    await expect(sheet.getByLabel('Порт')).toHaveValue('25');
    await sheet.getByLabel('Порт').fill(String(mail.port));
    await choose(sheet.getByLabel('Вход на сервер'), 'Без входа');
    await expect(sheet.getByLabel('Пароль ящика или пароль для программ')).toHaveCount(0);
    await sheet.getByRole('button', { name: 'Подключить и проверить' }).click();
    await expect(sheet.getByText('Письмо принято почтовым сервером')).toBeVisible();
    await expect(sheet).toContainText('Проверьте ящик ib.specialist@kaztbu.edu.kz');
    expect(mail.letters).toHaveLength(1);
    expect([mail.letters[0].from, mail.letters[0].to]).toEqual(['dlp@kaztbu.edu.kz', ['ib.specialist@kaztbu.edu.kz']]);
    stored = await setting();
    expect([stored.service, stored.username, stored.password_set, stored.security, stored.recipients]).toEqual([
      'own',
      '',
      false,
      'none',
      ['ib.specialist@kaztbu.edu.kz', 'ib.head@kaztbu.edu.kz'],
    ]);
    await capture(page, 'mailservices-own');
    await sheet.getByRole('button', { name: 'Закрыть' }).click();
    await expect(page.locator('.dlp-service.is-on')).toContainText('Свой почтовый сервер');
    await expect(now).toContainText(`127.0.0.1, порт ${mail.port}, без шифрования`);
    await expect(now).toContainText('без входа');
    // The test letter from the page itself.
    await now.getByRole('button', { name: 'Проверочное письмо' }).click();
    await expect(now.getByText('Письмо принято почтовым сервером')).toBeVisible();
    await expect.poll(() => mail.letters.length).toBe(2);
    await capture(page, 'mailservices-connected');

    // Disconnected: nothing is mailed any more, and the page says so.
    await now.getByRole('button', { name: 'Изменить', exact: true }).click();
    await expect(sheet.getByLabel('Адрес ящика')).toHaveValue('dlp@kaztbu.edu.kz');
    await sheet.getByRole('button', { name: 'Отключить' }).click();
    await page.getByRole('dialog', { name: 'Отключить Свой почтовый сервер?' }).getByRole('button', { name: 'Отключить' }).click();
    await expect(toast(page, 'Почтовый сервис отключён')).toBeVisible();
    await expect(page.getByText('Почтовый сервис не подключён')).toBeVisible();
    stored = await setting();
    expect([stored.host, stored.service, stored.password_set]).toEqual(['', '', false]);
    const audit = await (await page.request.get('/api/v1/audit-log?limit=50')).json();
    const actions = ((audit.items ?? audit) as Array<{ action: string }>).map((record) => record.action);
    expect(actions).toContain('settings.mail_server_changed');
    expect(actions).toContain('settings.mail_server_tested');
  } finally {
    // Whatever happened above, the next scenarios find no mail service.
    await page.request.put('/api/v1/settings/mail-server', { data: { host: '', port: 587, from: '', recipients: [], minimum_severity: 'high', clear_password: true } });
    await mail.close();
  }
  expect(errors).toEqual([]);
});
