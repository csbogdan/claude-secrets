# Accessibility identifiers

Parts in angle brackets are filled in at run time: `<name>` is the full secret name, `<project>` its first part, `<type>` a server type such as `api_key`, `<field>` a payload key such as `password`, `<KEY>` a key of an env bundle.

| Screen | Identifiers |
|---|---|
| First launch | `setup.server` `setup.password` `setup.connect` `error` |
| Lock screen | `lock.unlock` |
| List | `list.add` `list.menu` `row.<name>` `jump.<project>` `jump.to.<project>` `filter.clear`; the search field is the system one |
| Add menu | `add.<type>` |
| Filter menu | `filter.all` `filter.<type>` `filter.codes` `menu.hidden` `menu.settings` |
| Row swipe | `row.copy` (right) `row.delete` (left) |
| Row long press | `ctx.copy` `ctx.username` `ctx.code` `ctx.name` `ctx.edit` `ctx.hide` `ctx.delete` |
| Banner | `banner` (container) `banner.retry` `banner.password` |
| Delete alert | `delete.cancel` `delete.confirm` |
| Toast | `toast` |
| Detail | `detail.edit` `detail.hide` `detail.delete` `detail.versions` `detail.stale` `detail.retry` `detail.copyenv` `detail.revealall` `detail.code` `detail.code.copy` |
| Detail field | `field.<field>` (tap reveals and copies) `field.<field>.eye` `field.<field>.copy`; in an env bundle `<field>` is the key |
| Versions | `version.<number>` `versions.retry` `version.restore` `version.restore.confirm` |
| Add and edit | `form.type` `form.name` `form.projects` `form.project.<project>` `form.cancel` `form.save` `form.delete` `form.retry` `form.problem` `error` |
| Form values | `form.<field>` (a masked value is a button that reveals it, then a text field) `form.<field>.eye` (edit only) |
| Form details | `form.description` `form.service` `form.env` `form.metaurl` `form.tags` `form.aliases` `form.hidden` |
| Env bundle form | `env.add` `env.key` (one per row) `env.value.<KEY>` `env.eye.<KEY>` (edit only) `env.remove.<KEY>` |
| Generator | `form.generate` `form.length` `form.symbols` (login password and API key value only) |
| Form dialogs | `form.discard` `form.keep` `conflict.cancel` `conflict.overwrite` |
| Settings | `settings.server` `settings.faceid` `settings.done` |
| Server | `server.address` `server.password` `server.save` `server.confirm.cancel` `server.confirm.send` |
| Password asked again | `password.field` `password.save` `password.cancel` |
