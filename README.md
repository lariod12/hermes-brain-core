# Hermes Brain Core

Give local assistants a shared memory across sessions. Search Markdown notes, resume a task from its recorded evidence and inspect recent activity in a local dashboard. The command line works without a Hermes account, a model or a network connection.

**Keep the source checkout and your workspace separate.** This repository contains the tools. A build creates a new directory for your own notes, task history and local caches. Nothing is published or synced by the builder.

## Try it locally

Use Python 3.11 or newer. The release checks run on Python 3.14. From the source directory, choose a new sibling directory and run the following commands.

```sh
python -I -B -X utf8 distribution.py build ../my-brain
python -I -B -X utf8 distribution.py verify ../my-brain
cd ../my-brain
python -I -B -X utf8 tools/continuity/brain.py boot
```

The boot response is read-only and grants no permissions. The builder refuses existing targets and directories inside the source checkout. For Vietnamese messages, append `--language vi` to the build command. English is the default. Both editions preserve note contents in their original language.

### Find a note

Save the following text as `brain/projects/orchard.md` in the **built workspace**.

```markdown
# Orchard irrigation

Check the drip lines before opening the north valve.
```

Run this command from that workspace.

```sh
python -I -B -X utf8 tools/continuity/brain.py recall "orchard irrigation"
```

Results include a source path and a line number. Search uses text matches, including accent folding and Unicode phrases. It does not translate between languages. Language-specific commands depend on the available matching rules.

### Resume a task

The ledger records each revision separately under `work/events/`. Use one writer per workspace. Check the latest revision before updating an existing task.

```sh
python -I -B -X utf8 tools/continuity/ledger.py save --id orchard-check --project orchard --status active --goal "Check irrigation" --plan "Inspect lines" --why "Prevent leaks" --evidence "Valve closed" --next "Inspect north line" --check "Confirm no leaks"
python -I -B -X utf8 tools/continuity/brain.py resume --task orchard-check
```

## Workspace data

| Path in the built workspace | Purpose |
| --- | --- |
| `brain/projects/` | Project notes |
| `brain/lessons/` | Markdown lessons |
| `work/lesson-rules.json` | Optional local phrase-to-lesson mappings |
| `work/NOW.md` and `work/events/` | Current task summary and revision history |
| `work/local/` | Derived indexes and local activity data |

For example, to suggest a lesson from `brain/lessons/water-check.md`, put the following array in `work/lesson-rules.json`. Keep these rules in your workspace. The tool checks the source before recommending a lesson. A matching rule never grants permission.

```json
[
  {
    "slug": "water-check",
    "label": "Water",
    "phrases": ["check irrigation", "inspect drip lines"]
  }
]
```

## Optional connections

- Start the local dashboard with `python -I -B -X utf8 tools/brain-live/server.py --brain-root .`. Open [the dashboard](http://127.0.0.1:8787) on the same machine. Keep it on loopback.
- Run `python -I -B -X utf8 tools/continuity/brain.py serve` for MCP over standard input and output. This requires the optional Python MCP SDK. Configure a trusted client with an absolute script path in your built workspace.
- See [OpenCode setup](tools/connect/opencode-plugin/README.md) for the optional plugin.

Review what your client sends to a model provider before connecting private notes. A client may forward retrieved passages or session summaries. The draft helper defaults to local processing. Choosing another summarizer may invoke a configured model.

## Verification and updates

Run `python -I -B -X utf8 test_distribution.py` from the source directory. The tests use temporary workspaces and fictional data. [The runtime list](runtime.json) defines the packaged files. Review the [interface catalog](locales/vi.json) and [message catalog](locales/vi-messages.json) like source code, since the builder applies them to the runtime at build time.

Verification compares the installed tools with their receipt and the trusted checkout. It does not verify private notes or authenticate a publisher. Back up your workspace before upgrading. Test a fresh build in a new directory before moving any data. Never publish a built workspace, activity database, backup or personal configuration.
