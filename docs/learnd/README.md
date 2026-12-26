# The learning services

`oas-learnd` is one program for the three services that the agents use to learn together. This folder describes it.

| Role | What it does | Service in Go |
|---|---|---|
| `storage` | keeps files and gives them back | [openappsec-smartsync-shared-files](https://github.com/benerages/openappsec-smartsync-shared-files) |
| `sync` | learns from the files of a window when an agent asks for it | [openappsec-smartsync](https://github.com/benerages/openappsec-smartsync) |
| `tuning` | stores events in the database and suggests decisions | [openappsec-smartsync-tuning](https://github.com/benerages/openappsec-smartsync-tuning) |

**Work in progress: use the services in Go until a release here says otherwise.**

The texts in `behaviour` say what the services compute and how their files and answers look. [differences.md](differences.md) lists where the program differs from the services in Go on purpose. The comparison program reads that file too, so its entries have a fixed form.
