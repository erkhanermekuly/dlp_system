import { Button, Field, Input, makeStyles, tokens } from '@fluentui/react-components';
import { api, formValues, type Row } from '../services/api';
import { useLoader } from '../services/hooks';
import { useApp } from '../components/app-context';
import { Cell, DataTable, EmptyState, ErrorBar, Page, Panel, useFormStyles } from '../components/ui';

const useStyles = makeStyles({
  grid: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))', gap: tokens.spacingHorizontalL },
});

/** Reference lists used by policy scope, reports and access of department heads. */
export function DirectoriesPage() {
  const styles = useStyles();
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
    <Page title="Подразделения и группы" description="Справочники для области политик, отчётов и доступа. Записи также появляются сами при выпуске токена регистрации.">
      <ErrorBar message={departments.error || groups.error} />
      <div className={styles.grid}>
        <Panel flush title="Подразделения университета" count={departments.data?.length}>
          <DataTable
            label="Подразделения"
            pageSize={15}
            columns={[
              { key: 'name', title: 'Подразделение', render: (d: Row) => d.name, sort: (d: Row) => d.name },
              { key: 'endpoints', title: 'Устройств', render: (d: Row) => d.endpoints, sort: (d: Row) => d.endpoints },
              { key: 'users', title: 'Пользователей', render: (d: Row) => d.users, sort: (d: Row) => d.users },
            ]}
            rows={departments.data ?? []}
            rowKey={(row) => row.id}
            loading={departments.loading}
            empty={<EmptyState title="Подразделений пока нет" />}
          />
        </Panel>
        <Panel flush title="Группы устройств" count={groups.data?.length} description="Устройство может входить в несколько групп; состав меняется в карточке устройства">
          <DataTable
            label="Группы устройств"
            pageSize={15}
            columns={[
              { key: 'name', title: 'Группа', render: (g: Row) => <Cell primary={g.name} secondary={g.description} />, sort: (g: Row) => g.name },
              { key: 'endpoints', title: 'Устройств', render: (g: Row) => g.endpoints, sort: (g: Row) => g.endpoints },
            ]}
            rows={groups.data ?? []}
            rowKey={(row) => row.id}
            loading={groups.loading}
            empty={<EmptyState title="Групп пока нет" />}
          />
        </Panel>
      </div>
      {can('devices') && (
        <div className={styles.grid}>
          <Panel title="Добавить подразделение">
            <form className={form} onSubmit={add('/departments', departments.reload, 'Подразделение добавлено')}>
              <Field label="Новое подразделение" required>
                <Input name="name" required maxLength={200} />
              </Field>
              <div>
                <Button appearance="primary" type="submit">
                  Добавить подразделение
                </Button>
              </div>
            </form>
          </Panel>
          <Panel title="Добавить группу устройств">
            <form className={form} onSubmit={add('/endpoint-groups', groups.reload, 'Группа добавлена')}>
              <Field label="Новая группа" required>
                <Input name="name" required maxLength={200} />
              </Field>
              <Field label="Назначение группы">
                <Input name="description" maxLength={2000} />
              </Field>
              <div>
                <Button appearance="primary" type="submit">
                  Добавить группу
                </Button>
              </div>
            </form>
          </Panel>
        </div>
      )}
    </Page>
  );
}
