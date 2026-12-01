const { AclSandbox, tempWriteSid, workspaceWriteSid } = require('@deepseek-ai/dsh-sandbox-windows-acl');

async function main() {
    const [workspace, tempDir, command, ...args] = process.argv.slice(2);
    const sandbox = new AclSandbox({
        writableDirs: [workspace],
        tempDir,
        writeSid: workspaceWriteSid(workspace),
        tempWriteSid: tempWriteSid(tempDir),
        mode: 'workspace-write',
    });
    try {
        await sandbox.init();
        const { stdout, stderr, exitCode } = await sandbox.spawn({ command, args, cwd: workspace }).wait();
        process.stdout.write(stdout ?? '');
        process.stderr.write(stderr ?? '');
        process.exitCode = exitCode ?? 1;
    } finally {
        sandbox.dispose();
    }
}

main().catch(error => {
    console.error(error);
    process.exitCode = 1;
});
