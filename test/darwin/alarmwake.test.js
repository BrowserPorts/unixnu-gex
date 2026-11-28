// alarm's SIGALRM in the page (tests/darwin/src/alarmwake.c, the
// `darwin-dyn` image's): the process's real interval timer fires in its
// thread-call Worker, whose psignal posts SIGALRM to the process through the
// global kernel's table (a post from the kernel, no process its sender);
// the thread parked in a pipe's read, in accept and in pause, in its own
// Worker, takes it, runs its handler and fails with EINTR a second on, as
// in gexc.
import { System } from '../../runtime/src/index.js';
import { MemoryFilesystem } from '../../runtime/src/fs.js';
import { ROOT_OWNED, tarWithXattrs } from '../fixtures/xattr-tar.js';

export const meta = { hosts: ['browser'], arches: ['a64'], images: ['darwin-root', 'darwin-dyn'], timeout: 600 };

const PROG = '/var/tmp/gex-darwin-alarmwake';

export default async function (t) {
  const { eq, timeout } = t;
  const image = await (await fetch(t.work('darwin-dyn.json'))).json();
  const boot = Object.fromEntries(image.boot.map((f) => [f, new URL(t.work(`darwin-dyn/boot/${f}`))]));
  const disk0 = { url: t.work('darwin-root/disk0'), missing: new URL(t.work('darwin-root/disk0.missing')) };
  const sys = new System({ baseUrl: t.baseUrl, arch: 'aarch64', darwin: { boot, disk0, strict: true }, debug: t.debug() });
  const fs = new MemoryFilesystem(sys);
  fs.addTar(t.work('darwin-root/root.tar'), { lazy: t.work('darwin-root/root-lazy.json') });
  const body = new Uint8Array(await (await fetch(t.work('darwin-dyn/alarmwake'))).arrayBuffer());
  fs.addTar(tarWithXattrs(`private${PROG}`, body, ROOT_OWNED));
  await timeout(sys.boot(), 240000, 'boot');
  const native = image.native.alarmwake;
  eq("gexc's run", [native.stdout, native.status], ['alarmwake ok\n', 0]);
  const r = await timeout(sys.run([PROG]), 300000, 'alarmwake');
  await t.saveFile('console.txt', sys.state.console);
  eq('each wait ended by the alarm, as in gexc', r.stdout, native.stdout, `stderr: ${r.stderr.slice(-2000)}\nconsole: ${sys.state.console.slice(-3000)}`);
  eq('and it ends', r.code, 0, r.signal ? `signal ${r.signal}` : '');
  await sys.shutdown();
}
