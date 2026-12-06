# CPU profiles

```python
p = tt.profile("shop/api", duration_s=5)                # per process: CPU cores, samples, the hottest function
print(p[0]["functions"])                                 # SELF% (leaf), TOTAL% (anywhere in the stack), FUNCTION
print(p[0]["stacks"])                                    # the hottest stacks, leaf first
tt.profile("shop/api", "api", processes="java", frequency_hz=999, top=50)
```

- Samples the stacks of the selected processes on CPU at `frequency_hz` per CPU (default 99, max 999) for `duration_s` (default 5, max 60), on every node at once. Rows are processes with samples, the busiest first; percentages are shares of the process's samples, and `usage_cores` is estimated from them.
- Kernel frames come first and end in ` [k]`, so time in syscalls shows. vDSO code without a symbol (fast `clock_gettime`) is `[vdso]`. A frame without a name is `<file>+0x<offset>`, or its address outside a file. `unresolved_pct` is the share of samples whose leaf user frame has no name; `lost` counts samples of the pod whose stack could not be stored.
- User stacks are walked by frame pointers: full for Go and code built with frame pointers. A JVM needs `-XX:+PreserveFramePointer` and a perf map agent, Node.js `--perf-basic-prof`; teletap reads the map from `/tmp/perf-<pid>.map` in the container.
- Needs profiling on the node: `tt.info()` shows PROFILE, and why when it is missing.
