import { api, formValues, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { useApp } from '../components/app-context';
import { Cell, DataTable, EmptyState, ErrorBar, Page, Panel, useFormStyles, Button, Field, Input } from '../components/ui';
import { tr } from '../services/i18n';

/** Reference lists used by policy scope, reports and access of department heads. */
export function DirectoriesPage() {
  const form = useFormStyles();
  const { can, notify } = useApp();
  const departments = useLoader<Row[]>(() => api('/departments'), []);
  const groups = useLoader<Row[]>(() => api('/endpoint-groups'), []);

  const add = (path: string, reload: () => Promise<void>, done: string) => async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const target = event.currentTarget;
    try {
      await api(path, 'POST', formValues(target));
      target.reset();
      await reload();
      notify(done, 'success');
    } catch (problem) {
      notify((problem as Error).message, 'error');
    }
  };

  return (
    <Page title={tr("Подразделения и группы")} description={tr("Справочники для области политик, отчётов и доступа. Записи также появляются сами при выпуске токена регистрации.")}>
      <ErrorBar message={departments.error || groups.error} />
      <div className="dlp-grid-cards">
        <Panel flush title={tr("Подразделения университета")} count={departments.data?.length}>
          <DataTable
            label={tr("Подразделения")}
            pageSize={15}
            columns={[
              { key: 'name', title: tr("Подразделение"), render: (d: Row) => d.name, sort: (d: Row) => d.name },
              { key: 'endpoints', title: tr("Устройств"), render: (d: Row) => d.endpoints, sort: (d: Row) => d.endpoints },
              { key: 'users', title: tr("Пользователей"), render: (d: Row) => d.users, sort: (d: Row) => d.users },
            ]}
            rows={departments.data ?? []}
            rowKey={(row) => row.id}
            loading={departments.loading}
            empty={<EmptyState title={tr("Подразделений пока нет")} />}
          />
        </Panel>
        <Panel flush title={tr("Группы устройств")} count={groups.data?.length} description={tr("Устройство может входить в несколько групп; состав меняется в карточке устройства")}>
          <DataTable
            label={tr("Группы устройств")}
            pageSize={15}
            columns={[
              { key: 'name', title: tr("Группа"), render: (g: Row) => <Cell primary={g.name} secondary={g.description} />, sort: (g: Row) => g.name },
              { key: 'endpoints', title: tr("Устройств"), render: (g: Row) => g.endpoints, sort: (g: Row) => g.endpoints },
            ]}
            rows={groups.data ?? []}
            rowKey={(row) => row.id}
            loading={groups.loading}
            empty={<EmptyState title={tr("Групп пока нет")} />}
          />
        </Panel>
      </div>
      {can('devices') && (
        <div className="dlp-grid-cards">
          <Panel title={tr("Добавить подразделение")}>
            <form className={form} onSubmit={add('/departments', departments.reload, tr("Подразделение добавлено"))}>
              <Field label={tr("Новое подразделение")} required>
                <Input name="name" required maxLength={200} />
              </Field>
              <div>
                <Button appearance="primary" type="submit">
                  
                  {tr("Добавить подразделение")}
                </Button>
              </div>
            </form>
          </Panel>
          <Panel title={tr("Добавить группу устройств")}>
            <form className={form} onSubmit={add('/endpoint-groups', groups.reload, tr("Группа добавлена"))}>
              <Field label={tr("Новая группа")} required>
                <Input name="name" required maxLength={200} />
              </Field>
              <Field label={tr("Назначение группы")}>
                <Input name="description" maxLength={2000} />
              </Field>
              <div>
                <Button appearance="primary" type="submit">
                  
                  {tr("Добавить группу")}
                </Button>
              </div>
            </form>
          </Panel>
        </div>
      )}
    </Page>
  );
}
