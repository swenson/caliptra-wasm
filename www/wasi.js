// Licensed under the Apache-2.0 license
//
// Runs a wasm32-wasip1 command, with its files in memory. It has the parts of
// WASI preview 1 that Rust's standard library and test harness use. It works
// in browsers and in Node. `run` blocks until the command ends, so call it
// from a worker in a browser.

const ERRNO = {
  SUCCESS: 0,
  BADF: 8,
  EXIST: 20,
  INVAL: 28,
  ISDIR: 31,
  NOENT: 44,
  NOSYS: 52,
  NOTDIR: 54,
  SPIPE: 70,
};
const FILETYPE = { CHARACTER_DEVICE: 2, DIRECTORY: 3, REGULAR_FILE: 4 };
const OFLAGS = { CREAT: 1, DIRECTORY: 2, EXCL: 4, TRUNC: 8 };
const FDFLAGS_APPEND = 1;
const WHENCE = { SET: 0, CUR: 1, END: 2 };
const ROOT_FD = 3;

class Exit extends Error {
  constructor(code) {
    super(`exit ${code}`);
    this.code = code;
  }
}

// The files a command sees, by absolute path. Paths have no "." or "..".
export class MemoryFiles {
  constructor() {
    this.files = new Map();
    this.dirs = new Set(["/"]);
  }

  // Adds a file. `load` returns its bytes; it is called when the command
  // first opens the file.
  addLazy(path, load) {
    this.addDirs(path.slice(0, path.lastIndexOf("/")));
    this.files.set(path, { load, data: null, size: 0 });
  }

  addDirs(path) {
    for (let i = path.length; i > 0; i = path.lastIndexOf("/", i - 1)) this.dirs.add(path.slice(0, i));
  }

  // Returns the file with its bytes loaded, or undefined.
  open(path) {
    const file = this.files.get(path);
    if (file?.load) {
      file.data = file.load();
      file.size = file.data.length;
      file.load = null;
    }
    return file;
  }

  create(path) {
    const file = { load: null, data: new Uint8Array(0), size: 0 };
    this.files.set(path, file);
    return file;
  }
}

function writeAt(file, offset, bytes) {
  const end = offset + bytes.length;
  if (end > file.data.length) {
    const grown = new Uint8Array(Math.max(end, file.data.length * 2));
    grown.set(file.data.subarray(0, file.size));
    file.data = grown;
  }
  file.data.set(bytes, offset);
  file.size = Math.max(file.size, end);
}

// Runs `module` and returns `{ code, error }`: the exit code, or the error
// that ended the command (a Rust panic ends in a trap). `onOutput(text)` gets
// stdout and stderr as they are written.
export function run(module, { args = [], env = {}, files = new MemoryFiles(), onOutput = () => {} }) {
  let memory;
  const view = () => new DataView(memory.buffer);
  const bytes = (ptr, len) => new Uint8Array(memory.buffer, ptr, len);
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  // Keeps a UTF-8 sequence that is split between two writes.
  const outputDecoder = new TextDecoder();

  const fds = new Map([
    [0, { kind: "stdio" }],
    [1, { kind: "stdio" }],
    [2, { kind: "stdio" }],
    [ROOT_FD, { kind: "dir", path: "/" }],
  ]);
  let nextFd = ROOT_FD + 1;

  const resolve = (dir, ptr, len) => {
    const parts = [];
    for (const part of `${dir.path}/${decoder.decode(bytes(ptr, len))}`.split("/")) {
      if (part === "..") parts.pop();
      else if (part && part !== ".") parts.push(part);
    }
    return "/" + parts.join("/");
  };

  // Calls `each(chunk)` for the buffers of an iovec array, until it returns
  // less than the chunk's length. Writes the total to `totalPtr`.
  const forIovs = (iovs, count, totalPtr, each) => {
    let total = 0;
    for (let i = 0; i < count; i++) {
      const len = view().getUint32(iovs + 8 * i + 4, true);
      const done = each(bytes(view().getUint32(iovs + 8 * i, true), len));
      total += done;
      if (done < len) break;
    }
    view().setUint32(totalPtr, total, true);
    return ERRNO.SUCCESS;
  };

  const writeFilestat = (ptr, filetype, size) => {
    bytes(ptr, 64).fill(0);
    view().setUint8(ptr + 16, filetype);
    view().setBigUint64(ptr + 32, BigInt(size), true);
    return ERRNO.SUCCESS;
  };

  const strings = (list) => {
    const encoded = list.map((s) => encoder.encode(s + "\0"));
    return {
      sizes(countPtr, sizePtr) {
        view().setUint32(countPtr, encoded.length, true);
        view().setUint32(sizePtr, encoded.reduce((n, s) => n + s.length, 0), true);
        return ERRNO.SUCCESS;
      },
      get(ptrs, buf) {
        for (const s of encoded) {
          view().setUint32(ptrs, buf, true);
          bytes(buf, s.length).set(s);
          ptrs += 4;
          buf += s.length;
        }
        return ERRNO.SUCCESS;
      },
    };
  };
  const argStrings = strings(args);
  const envStrings = strings(Object.entries(env).map(([k, v]) => `${k}=${v}`));

  const wasi = {
    args_sizes_get: argStrings.sizes,
    args_get: argStrings.get,
    environ_sizes_get: envStrings.sizes,
    environ_get: envStrings.get,

    random_get(ptr, len) {
      // getRandomValues fills at most 64 KiB.
      for (let i = 0; i < len; i += 65536) crypto.getRandomValues(bytes(ptr + i, Math.min(65536, len - i)));
      return ERRNO.SUCCESS;
    },
    clock_time_get(clock, _precision, ptr) {
      const ms = clock === 0 ? Date.now() : performance.now();
      view().setBigUint64(ptr, BigInt(Math.round(ms * 1e6)), true);
      return ERRNO.SUCCESS;
    },
    sched_yield: () => ERRNO.SUCCESS,
    proc_exit(code) {
      throw new Exit(code);
    },

    fd_close: (fd) => (fds.delete(fd) ? ERRNO.SUCCESS : ERRNO.BADF),
    fd_fdstat_get(fd, ptr) {
      const f = fds.get(fd);
      if (!f) return ERRNO.BADF;
      bytes(ptr, 24).fill(0);
      view().setUint8(
        ptr,
        { stdio: FILETYPE.CHARACTER_DEVICE, dir: FILETYPE.DIRECTORY, file: FILETYPE.REGULAR_FILE }[f.kind],
      );
      view().setUint16(ptr + 2, f.append ? FDFLAGS_APPEND : 0, true);
      // All rights.
      view().setBigUint64(ptr + 8, ~0n, true);
      view().setBigUint64(ptr + 16, ~0n, true);
      return ERRNO.SUCCESS;
    },
    fd_filestat_get(fd, ptr) {
      const f = fds.get(fd);
      if (!f) return ERRNO.BADF;
      if (f.kind === "file") return writeFilestat(ptr, FILETYPE.REGULAR_FILE, f.file.size);
      return writeFilestat(ptr, f.kind === "dir" ? FILETYPE.DIRECTORY : FILETYPE.CHARACTER_DEVICE, 0);
    },
    fd_prestat_get(fd, ptr) {
      if (fd !== ROOT_FD) return ERRNO.BADF;
      view().setUint32(ptr, 0, true);
      view().setUint32(ptr + 4, 1, true);
      return ERRNO.SUCCESS;
    },
    fd_prestat_dir_name(fd, ptr) {
      if (fd !== ROOT_FD) return ERRNO.BADF;
      bytes(ptr, 1)[0] = "/".charCodeAt(0);
      return ERRNO.SUCCESS;
    },
    fd_read(fd, iovs, count, totalPtr) {
      const f = fds.get(fd);
      if (f?.kind === "stdio") return forIovs(iovs, 0, totalPtr);
      if (f?.kind !== "file") return ERRNO.BADF;
      return forIovs(iovs, count, totalPtr, (chunk) => {
        const data = f.file.data.subarray(f.offset, Math.min(f.offset + chunk.length, f.file.size));
        chunk.set(data);
        f.offset += data.length;
        return data.length;
      });
    },
    fd_write(fd, iovs, count, totalPtr) {
      const f = fds.get(fd);
      if (!f || f.kind === "dir") return ERRNO.BADF;
      return forIovs(iovs, count, totalPtr, (chunk) => {
        if (f.kind === "stdio") {
          onOutput(outputDecoder.decode(chunk.slice(), { stream: true }));
        } else {
          if (f.append) f.offset = f.file.size;
          writeAt(f.file, f.offset, chunk);
          f.offset += chunk.length;
        }
        return chunk.length;
      });
    },
    fd_seek(fd, offset, whence, ptr) {
      const f = fds.get(fd);
      if (!f) return ERRNO.BADF;
      if (f.kind !== "file") return ERRNO.SPIPE;
      const base = { [WHENCE.SET]: 0, [WHENCE.CUR]: f.offset, [WHENCE.END]: f.file.size }[whence];
      const to = base + Number(offset);
      if (!(to >= 0)) return ERRNO.INVAL;
      f.offset = to;
      view().setBigUint64(ptr, BigInt(to), true);
      return ERRNO.SUCCESS;
    },

    path_create_directory(fd, ptr, len) {
      const path = resolve(fds.get(fd), ptr, len);
      if (files.dirs.has(path) || files.files.has(path)) return ERRNO.EXIST;
      files.addDirs(path);
      return ERRNO.SUCCESS;
    },
    path_filestat_get(fd, _flags, ptr, len, statPtr) {
      const path = resolve(fds.get(fd), ptr, len);
      if (files.dirs.has(path)) return writeFilestat(statPtr, FILETYPE.DIRECTORY, 0);
      const file = files.open(path);
      return file ? writeFilestat(statPtr, FILETYPE.REGULAR_FILE, file.size) : ERRNO.NOENT;
    },
    path_open(fd, _dirflags, ptr, len, oflags, _rights, _inheriting, fdflags, fdPtr) {
      const path = resolve(fds.get(fd), ptr, len);
      let entry;
      if (files.dirs.has(path)) {
        if (oflags & (OFLAGS.CREAT | OFLAGS.TRUNC)) return ERRNO.ISDIR;
        entry = { kind: "dir", path };
      } else {
        let file = files.open(path);
        if (file && oflags & OFLAGS.EXCL) return ERRNO.EXIST;
        if (file && oflags & OFLAGS.DIRECTORY) return ERRNO.NOTDIR;
        if (!file && !(oflags & OFLAGS.CREAT)) return ERRNO.NOENT;
        if (!file || oflags & OFLAGS.TRUNC) file = files.create(path);
        entry = { kind: "file", file, offset: 0, append: (fdflags & FDFLAGS_APPEND) !== 0 };
      }
      fds.set(nextFd, entry);
      view().setUint32(fdPtr, nextFd++, true);
      return ERRNO.SUCCESS;
    },
  };

  const imports = {};
  for (const { module: from, name } of WebAssembly.Module.imports(module)) {
    imports[from] ??= {};
    imports[from][name] = wasi[name] ?? (() => ERRNO.NOSYS);
  }
  const { exports } = new WebAssembly.Instance(module, imports);
  memory = exports.memory;
  try {
    exports._start();
    return { code: 0, error: null };
  } catch (e) {
    if (e instanceof Exit) return { code: e.code, error: null };
    return { code: null, error: e };
  }
}
