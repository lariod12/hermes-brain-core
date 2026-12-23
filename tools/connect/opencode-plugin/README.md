# Hermes Brain for OpenCode

This OpenCode v2 plugin adds a session summary and task reminders to the context sent to the model. It calls [hook.py](../hook.py) and [assistant.py](../assistant.py) locally through Python. The plugin makes no model or network requests of its own. OpenCode may send the added context to your model provider.

## Setup

The reference version is OpenCode 2.2.5. Set `HERMES_BRAIN_ROOT` to the absolute path of the built workspace before starting OpenCode. The in-place plugin resolves its workspace relative to its installation. Set the variable explicitly for a copied plugin.

From the built workspace root in Bash or Git Bash, set the environment and choose one installation method.

```bash
export HERMES_BRAIN_ROOT="$PWD"
export HERMES_BRAIN_PYTHON="python"
```

### Install a copy

```bash
mkdir -p "$HOME/.config/opencode/plugins"
cp -R "$HERMES_BRAIN_ROOT/tools/connect/opencode-plugin" \
  "$HOME/.config/opencode/plugins/hermes-brain"
```

The package exports `index.js` directly. There is no build or package installation step. To follow changes in the workspace, you can use a symbolic link in place of the copy if your system allows it.

```bash
ln -s "$HERMES_BRAIN_ROOT/tools/connect/opencode-plugin" \
  "$HOME/.config/opencode/plugins/hermes-brain"
```

### Reference the checkout in configuration

Add the plugin path to the existing `plugins` array in `~/.config/opencode/opencode.json`. Replace `{{BRAIN_ROOT}}` with the absolute path. Preserve existing plugins and any `mcp.servers.brain` configuration.

```json
{
  "plugins": [
    "{{BRAIN_ROOT}}/tools/connect/opencode-plugin"
  ]
}
```

## Settings

| Variable | Default | Effect |
| --- | --- | --- |
| `HERMES_BRAIN_ROOT` | `DEFAULT_ROOT` in `index.js` | Selects the checkout containing `tools/connect/hook.py`. |
| `HERMES_BRAIN_PYTHON` | `python` | Selects the Python executable for local hooks. |
| `HERMES_BRAIN_OFF` | Unset | Set to `1` to disable the plugin's hooks and context additions. |
| `HERMES_BRAIN_DRAFTS` | Enabled | Set to `0` to stop new drafts, checkpoint events, and Brain Live activity signals. |

You can also disable the plugin by adding `"-hermes-brain"` to the OpenCode `plugins` array.

## Continue a task

Ask OpenCode to continue a task using an existing project name or task ID. Check the suggested revision against the latest record before acting. A short follow-up in the same session can reuse the previous match.

- The first `context` hook for a session requests a snapshot before a model call. The plugin tracks up to 200 session IDs. Open a new session to refresh the snapshot. The hook has a 20-second timeout and a 16,000-character output limit.
- The `prompt` hook keeps the latest prompt in memory and leaves `event.prompt.text` unchanged. The next `context` hook uses it once. Lookup uses up to 500 filtered characters and can miss or misidentify a task.
- Per-turn lookups have a 10-second timeout. Reminders are limited to 2,000 characters. Errors, retries, risky operations, and requests for lessons can trigger an experience lookup. A tool failure or an edit without a subsequent check can trigger a verification reminder.
- If a hook fails to start, times out, or exits with an error, the plugin skips its output and writes a short error to standard error. The session can continue.

## Local drafts and Brain Live

With drafts enabled and `ctx.event.subscribe` available, the plugin updates a local record for each turn in `work/local/opencode/`, including chat-only turns. It uses a random turn ID. Drafts contain metadata such as task candidates, revision numbers, counters, and execution status. They omit raw conversations, commands, and tool output. The separate checkpoint hook can receive an explicit handoff line from a successful turn.

Run `python -I -B -X utf8 tools/brain-live/server.py --brain-root .` from the built workspace from a trusted checkout and open [the local dashboard](http://127.0.0.1:8787). Start a turn in OpenCode to see activity. OpenCode counts as one agent across multiple turns. Select a note to inspect its branch. Suggested tasks are search results and proposed lessons still need review.

Activity signals can include up to three note IDs. The server hides protected note IDs. While a turn is running, the plugin refreshes its signal every 20 seconds for up to 120 seconds after the last event. The dashboard stops counting an agent as active after 45 seconds of silence. Direct MCP calls may be absent from this view.

The plugin can use up to 80 recent drafts for the same task and revision. It skips ambiguous matches and avoids attributing overlapping turns when it cannot identify them. Draft lookup and reporting cover the last 30 days. Older files remain on disk. Drafts do not automatically become approved lessons or official task records.

## Review activity

Run this command from the built workspace root.

```sh
python -I -B -X utf8 tools/connect/assistant.py report
```

The report counts turns with edits and turns where a recognized check followed the last edit. These counts cannot establish whether the check passed, a lesson helped, or the work is complete.
