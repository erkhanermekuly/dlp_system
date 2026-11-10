import {test,expect} from '@playwright/test';
import {readFileSync} from 'node:fs';
import {randomUUID} from 'node:crypto';
const password=readFileSync('../data/local-admin.txt','utf8').trim();

test('fleet: operational alert, report verification and role reassignment',async({page,request})=>{
 const failures:string[]=[];page.on('pageerror',e=>failures.push(e.message));
 await page.goto('/');await page.getByLabel('Логин',{exact:true}).fill('admin');await page.getByLabel('Пароль',{exact:true}).fill(password);await page.getByRole('button',{name:'Войти в систему'}).click();
 await expect(page.getByRole('heading',{name:'Обзор безопасности',exact:true})).toBeVisible();
 const suffix=Date.now().toString();const hostname='UI-ERROR-'+suffix;
 const token=await page.request.post('/api/v1/enrollment-tokens',{data:{department:'Synthetic browser monitor'}});expect(token.ok()).toBe(true);
 const enrollment=await page.request.post('/api/v1/agents/enroll',{data:{token:(await token.json()).token,hostname,agent_version:'0.2.0'}});expect(enrollment.ok()).toBe(true);
 const identity=await enrollment.json();const sent=await page.request.post('/api/v1/agents/events:batch',{headers:{Authorization:'Bearer '+identity.agent_token},data:{events:[{event_id:randomUUID(),event_type:'agent.queue_overflow',occurred_at:new Date().toISOString(),details:{dropped_total:42,synthetic:true}}]}});expect(sent.ok()).toBe(true);
 await page.getByRole('button',{name:'Управление защитой',exact:true}).click();await page.getByRole('button',{name:'Оперативный контроль',exact:true}).click();await page.getByRole('combobox',{name:'Тип тревоги',exact:true}).selectOption('agent_error');await page.getByRole('button',{name:'Проверить сейчас',exact:true}).click();
 const card=page.locator('.fleet-alert').filter({hasText:hostname});await expect(card).toBeVisible();await card.getByRole('button',{name:'Принять в работу',exact:true}).click();await card.getByLabel('Комментарий к тревоге').fill('Синтетическая проверка переполнения очереди');await card.getByRole('button',{name:'Сохранить принятие',exact:true}).click();await expect(card.getByText('Принята в работу',{exact:true})).toBeVisible();
 await page.evaluate(()=>window.scrollTo(0,0));await page.screenshot({path:'../data/fleet-monitor-desktop.png'});
 await page.getByRole('button',{name:'Покрытие защиты',exact:true}).click();await expect(page.getByRole('heading',{name:'Снимок состояния защиты',exact:true})).toBeVisible();
 const downloading=page.waitForEvent('download');await page.getByRole('link',{name:'Скачать проверяемый отчёт'}).click();const download=await downloading;const report=readFileSync((await download.path())!);expect(JSON.parse(report.toString()).report.schema).toBe('university-dlp.readiness.v1');
 await page.getByLabel('Файл отчёта JSON').setInputFiles({name:'readiness.json',mimeType:'application/json',buffer:report});await page.getByRole('button',{name:'Проверить целостность',exact:true}).click();await expect(page.getByText('Целостность отчёта подтверждена. Снимок может быть устаревшим.',{exact:true})).toBeVisible();
 const username='fleet-'+suffix;const staffPassword='Browser-Synthetic-Password-123!';const created=await page.request.post('/api/v1/users',{data:{username,name:'Fleet synthetic user',password:staffPassword,role:'analyst'}});expect(created.ok()).toBe(true);const staff=await created.json();
 await page.getByRole('button',{name:'Роли и доступ',exact:true}).click();await page.getByRole('combobox',{name:'Чьи права изменить',exact:true}).selectOption(staff.id);await page.getByRole('combobox',{name:'Новая роль',exact:true}).selectOption('manager');await page.getByLabel('Подразделение',{exact:true}).fill('Browser scoped department');await page.getByLabel('Основание изменения',{exact:true}).fill('Проверка изменения ответственности в браузере');await page.getByRole('button',{name:'Изменить права и отозвать сессии',exact:true}).click();await expect(page.getByText(/Полномочия изменены. Все сессии пользователя завершены/)).toBeVisible();
 const login=await request.post('/api/v1/auth/login',{data:{username,password:staffPassword}});expect(login.ok()).toBe(true);expect((await login.json()).role).toBe('manager');expect((await request.get('/api/v1/events')).status()).toBe(403);expect((await request.get('/api/v1/reports/summary')).ok()).toBe(true);
 await page.getByRole('button',{name:'Покрытие защиты',exact:true}).click();await expect(page.getByRole('heading',{name:'Снимок состояния защиты',exact:true})).toBeVisible();await page.setViewportSize({width:390,height:844});await page.screenshot({path:'../data/fleet-readiness-mobile.png',fullPage:true});expect(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth)).toBe(true);
 expect(failures).toEqual([]);
});
