// tests/darwin/src/xproc.c on the page, two processes at once: the first
// writes its pid to a file it keeps open and waits; the second asks
// proc_info for the first's descriptors (PROC_PIDLISTFDS), each vnode
// one's path (PROC_PIDFDVNODEPATHINFO) and its threads
// (PROC_PIDLISTTHREADIDS). Natively one host process holds every task's
// tables. In the page each process's are in its own memory: the second's
// call asks the first for them, which makes the answer from its own; the
// run is strict, so a report would stop it.
import { System } from '../../runtime/src/index.js';
import { MemoryFilesystem } from '../../runtime/src/fs.js';

export const meta = { hosts: ['browser'], arches: ['a64'], images: ['darwin-static'], timeout: 300 };

const PIDFILE = '/var/tmp/xproc.pid';

export default async function (t) {
  const { eq, timeout } = t;
  const image = await (await fetch(t.work('darwin-static.json'))).json();
  const boot = Object.fromEntries(image.boot.map((f) => [f, new URL(t.work(`darwin-static/boot/${f}`))]));
  const sys = new System({ baseUrl: t.baseUrl, arch: 'aarch64', darwin: { boot, strict: true }, debug: t.debug() });
  const fs = new MemoryFilesystem(sys);
  // The device's layout, as gexc's root has it: /var is a link to
  // private/var, whose tmp (mode 1777) the pid file is made in.
  fs.addFiles({ '/private/var/tmp/xproc': new URL(t.work('darwin-static/xproc')) }, { mode: 0o755 });
  await timeout(sys.boot(), 60000, 'boot');
  await fs.rm('/var/tmp');
  await fs.rm('/var');
  await fs.symlink('private/var', '/var');
  await fs.chmod('/private/var/tmp', 0o1777);
  const ctx = (r) => `stderr: ${r.stderr.slice(-2000)}\nconsole: ${sys.state.console.slice(-3000)}`;
  const holding = timeout(sys.run(['/private/var/tmp/xproc', 'hold', PIDFILE]), 60000, 'xproc hold');
  const looked = await timeout(sys.run(['/private/var/tmp/xproc', 'fds', PIDFILE]), 60000, 'xproc fds');
  const held = await holding;
  await t.saveFile('console.txt', sys.state.console);
  eq("the second process gets the first's descriptors, their paths and its one thread", looked.stdout, 'xproc fds 0 1 1 1\n', ctx(looked));
  eq('and it ends', looked.code, 0, looked.signal ? `signal ${looked.signal}` : undefined);
  eq('the first sees its mark and ends', held.stdout, 'xproc held nice 0\n', ctx(held));
  eq('with status 0', held.code, 0, held.signal ? `signal ${held.signal}` : undefined);
  await sys.shutdown();
}
