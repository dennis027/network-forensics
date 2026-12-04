import { onUnmounted } from "vue";

/** Poll ``fn`` every ``ms`` until it returns true (done) or the component unmounts. */
export function usePoll() {
  let timer: ReturnType<typeof setTimeout> | null = null;
  let stopped = false;
  onUnmounted(() => {
    stopped = true;
    if (timer) clearTimeout(timer);
  });
  return function poll(fn: () => Promise<boolean>, ms = 1000, maxTries = 300) {
    let tries = 0;
    const tick = async () => {
      if (stopped) return;
      let done = false;
      try {
        done = await fn();
      } catch {
        done = true;
      }
      if (!done && ++tries < maxTries) timer = setTimeout(tick, ms);
    };
    tick();
  };
}
