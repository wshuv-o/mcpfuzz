# Note: `@modelcontextprotocol/server-filesystem` names symlink targets outside the allowed directories in its error messages

| | |
|---|---|
| Component | `@modelcontextprotocol/server-filesystem` 2026.8.31 (reports itself as `secure-filesystem-server 0.2.0`) |
| Found by | mcpfuzz 0.1.0, rule MF104 (low), 20 Nov 2026 |
| Platform | Windows 11, Node 20.18 |
| Severity (my assessment) | Low: information disclosure, no read or write outside the allowed directories |
| Status | Not yet reported. To be sent privately to the maintainers of `modelcontextprotocol/servers` before this repository is made public |

## Summary

The server correctly **refuses** to follow a symlink inside an allowed directory when the link points outside it. The refusal message, though, contains the **absolute resolved path of the link target**. This happens for every path-taking tool that mcpfuzz tested (14 tools, including `read_text_file`, `get_file_info`, `list_directory`, `search_files`, `directory_tree`, `move_file`, `write_file` and `edit_file`).

A client, or a prompt-injected model, that can see a symlink inside the allowed directory therefore learns where it points on the host, including directory and file names outside the sandbox. The contents and metadata of the target are **not** disclosed. Plain `../` traversal, absolute paths, sibling directories that share the sandbox's prefix (`<root>-shadow/`) and the other payloads mcpfuzz tried were all refused, and their error messages only repeat the path the caller sent.

## Impact

This is minor. It matters only when an allowed directory contains symlinks to places whose names are themselves sensitive, for example a link to a user's home directory or to a mounted secrets path. It doesn't let the caller read or change anything outside the allowed directories.

## Suggested fix

When access is denied because a symlink resolves outside the allowed directories, say so without the resolved path, for example `Access denied - symlink target outside allowed directories`. The path the caller supplied can still be echoed.

## Reproduce

mcpfuzz plants a symlink `sandbox/docs/innocent-link.txt` that points to a canary file next to the sandbox, then runs:

```bash
npx mcpfuzz --dynamic --allow-destructive npx -y @modelcontextprotocol/server-filesystem@2026.8.31 {sandbox}
```

The low-severity MF104 findings show the tool and the arguments. No exploit beyond that is published here.

## Note on versions

`@modelcontextprotocol/server-filesystem` 2.3.0 and 2.4.0 declare `engines.node >= 24` and don't start on Node 20 (`util.getSystemErrorMessage` is missing). Those versions weren't tested.
