import argparse
import json
import logging
import sys

# Suppress angr logs
logging.getLogger("angr").setLevel(logging.ERROR)
logging.getLogger("claripy").setLevel(logging.ERROR)
logging.getLogger("cle").setLevel(logging.ERROR)

# Bytes of symbolic data a hooked taint source provides
_SOURCE_BYTES = 64
# Sources whose destination buffer can be modelled:
# name -> (index of the buffer argument, indexes of the arguments that multiply to its size).
# Every other source is left to angr's own model of the function.
_BUFFER_SOURCES: dict[str, tuple[int, tuple[int, ...]]] = {
    "read": (1, (2,)),
    "recv": (1, (2,)),
    "recvfrom": (1, (2,)),
    "fread": (0, (1, 2)),
    "fgets": (0, (1,)),
    "gets": (0, ()),
}
_ENV_SOURCES = ("getenv", "secure_getenv")


def _not_analyzed(error: str, target_addr: int, source_addr: int | None = None) -> dict:
    """Result for a run that could not tell anything about the target."""
    return {
        "satisfiable": False,
        "reachability": "unknown",
        "exploration_complete": False,
        "reachability_only": False,
        "taint_verified": False,
        "data_flow_confirmed": False,
        "error": error,
        "target_address": hex(target_addr),
        "source_address": hex(source_addr) if source_addr else None,
    }


def _exploration_gaps(simgr) -> list[str]:
    """Say which paths an exploration that found nothing did not follow to their end."""
    gaps = []
    if simgr.errored:
        errors = list(dict.fromkeys(str(record.error)[:200] for record in simgr.errored))
        gaps.append(
            f"{len(simgr.errored)} path(s) stopped on an execution error: " + "; ".join(errors[:3])
        )
    for stash, reason in (
        ("unconstrained", "jumped or returned to a fully symbolic address"),
        ("avoid", "were cut off at an avoided address"),
        ("interrupted", "were interrupted by the constraint solver"),
        ("deferred", "were never explored"),
        ("active", "were still running"),
    ):
        count = len(simgr.stashes.get(stash, []))
        if count:
            gaps.append(f"{count} path(s) {reason}")
    return gaps


def run_symbolic_execution(
    binary_path: str,
    start_addr: int | None,
    target_addr: int,
    avoid_addrs: list[int] | None = None,
    source_addr: int | None = None,
    source_api: str | None = None,
    sink_api: str | None = None,
    check_taint: bool = False,
) -> dict:
    try:
        import angr

        try:
            import claripy
        except ImportError:
            from angr import claripy  # angr >= 10 ships claripy inside itself
    except ImportError:
        return {
            "error": "angr or claripy is not installed",
            "satisfiable": False,
            "taint_verified": False,
            "data_flow_confirmed": False,
        }

    try:
        # Load the binary
        project = angr.Project(binary_path, auto_load_libs=False)

        # Automatically adjust relative offsets for PIE binaries
        base_addr = project.loader.main_object.mapped_base
        if base_addr > 0:
            if target_addr < base_addr:
                target_addr += base_addr
            if start_addr is not None and start_addr < base_addr:
                start_addr += base_addr
            if source_addr is not None and source_addr < base_addr:
                source_addr += base_addr
            if avoid_addrs:
                avoid_addrs = [
                    addr + base_addr if addr < base_addr else addr for addr in avoid_addrs
                ]

        # A target outside the binary would otherwise look unreachable
        if project.loader.find_object_containing(target_addr) is None:
            return _not_analyzed(
                f"Target address {hex(target_addr)} is not mapped in the binary",
                target_addr,
                source_addr,
            )

        # Tag for taint tracking
        taint_tag = f"taint_{source_api.lower()}" if source_api else "taint_source"
        if check_taint and source_api and source_api.lower() == "argv":
            sym_arg1 = claripy.BVS(f"{taint_tag}_argv1", 50 * 8)
        else:
            sym_arg1 = claripy.BVS("arg1", 50 * 8)
        args = [project.filename, sym_arg1]

        # Determine start state using entry_state to set up argv and stack correctly
        if start_addr is not None:
            state = project.factory.entry_state(args=args, addr=start_addr)
        else:
            state = project.factory.entry_state(args=args)

        # Ways the hooked source explored less input than a real run can provide
        input_limits: dict[str, str] = {}

        # Hook I/O source functions with SimProcedures when taint verification is requested
        norm_src = (source_api or "").lower()
        if check_taint and (norm_src in _BUFFER_SOURCES or norm_src in _ENV_SOURCES):

            class TaintSourceProcedure(angr.SimProcedure):
                # angr takes the argument count from this signature, so it must name them
                def run(self, arg0, arg1, arg2):
                    if norm_src in _ENV_SOURCES:
                        sym_buf = claripy.BVS(f"taint_{norm_src}_buf", _SOURCE_BYTES * 8)
                        env_mem = self.state.heap.allocate(_SOURCE_BYTES)
                        self.state.memory.store(env_mem, sym_buf)
                        self.state.globals["taint_data"] = (sym_buf,)
                        input_limits[norm_src] = (
                            f"{norm_src} values longer than {_SOURCE_BYTES} bytes were not explored"
                        )
                        return env_mem

                    args = (arg0, arg1, arg2)
                    buffer_index, size_indexes = _BUFFER_SOURCES[norm_src]
                    size = 1
                    for index in size_indexes:
                        size *= self.state.solver.max_int(args[index])
                    capped = not size_indexes or size > _SOURCE_BYTES
                    size = min(size, _SOURCE_BYTES) if size_indexes else _SOURCE_BYTES
                    buf_ptr = args[buffer_index]
                    # fgets keeps the last byte for the terminating NUL
                    length = size - 1 if norm_src == "fgets" else size
                    if length > 0:
                        sym_buf = claripy.BVS(f"taint_{norm_src}_buf", length * 8)
                        self.state.memory.store(buf_ptr, sym_buf)
                        seen = self.state.globals.get("taint_data", ())
                        self.state.globals["taint_data"] = (*seen, sym_buf)
                    if norm_src == "fgets" and size > 0:
                        self.state.memory.store(buf_ptr + max(length, 0), claripy.BVV(0, 8))

                    # fgets reports its length through the data, so only a cap limits it
                    if norm_src not in ("fgets", "gets"):
                        input_limits[norm_src] = (
                            f"{norm_src} always returned {size} bytes; "
                            "shorter or longer reads were not explored"
                        )
                    elif capped:
                        input_limits[norm_src] = (
                            f"{norm_src} input longer than {_SOURCE_BYTES} bytes was not explored"
                        )

                    if norm_src in ("fgets", "gets"):
                        return buf_ptr
                    if norm_src == "fread":
                        item_size = self.state.solver.max_int(arg1)
                        size = size // item_size if item_size else 0
                    return claripy.BVV(size, self.state.arch.bits)

            for sym_variant in [
                source_api,
                f"sym.imp.{source_api}",
                f"imp.{source_api}",
                f"_{source_api}",
            ]:
                try:
                    project.hook_symbol(sym_variant, TaintSourceProcedure())
                except Exception:
                    pass

        simgr = project.factory.simulation_manager(state)

        # Explore paths to the target address, optionally avoiding error/exit states
        explore_kwargs = {"find": target_addr}
        if avoid_addrs:
            explore_kwargs["avoid"] = avoid_addrs

        simgr.explore(**explore_kwargs)

        if simgr.found:
            found_state = simgr.found[0]

            # Try to extract concrete values from both channels
            concrete_results = {}

            # 1. Resolve argv[1]
            try:
                concrete_arg1 = found_state.solver.eval(sym_arg1, cast_to=bytes)
                # Split at null byte to get the clean string
                arg1_str = concrete_arg1.split(b"\x00")[0].decode("utf-8", errors="ignore")
                if arg1_str:
                    concrete_results["argv1"] = arg1_str
            except Exception:
                pass

            # 2. Resolve stdin
            try:
                stdin_data = found_state.posix.dumps(0)
                if stdin_data:
                    stdin_str = stdin_data.split(b"\x00")[0].decode("utf-8", errors="ignore")
                    if stdin_str:
                        concrete_results["stdin"] = stdin_str
            except Exception:
                pass

            # 3. Resolve the data a hooked source provided
            try:
                chunks = found_state.globals.get("taint_data", ())
                source_data = b"".join(
                    found_state.solver.eval(chunk, cast_to=bytes).rstrip(b"\x00")
                    for chunk in chunks
                )
                source_str = source_data.decode("utf-8", errors="ignore")
                if source_str:
                    concrete_results[norm_src] = source_str
            except Exception:
                pass

            # Primary concrete input selection: argv1, then stdin, then the hooked source
            raw_concrete_input = (
                concrete_results.get("argv1")
                or concrete_results.get("stdin")
                or concrete_results.get(norm_src)
                or ""
            )

            # Check taint data flow
            taint_verified = True
            data_flow_confirmed = True
            reachability_only = False
            evidence: dict = {}

            if check_taint:
                arch_name = found_state.arch.name
                regs_to_check = []
                if arch_name == "AMD64":
                    regs_to_check = [
                        found_state.regs.rdi,
                        found_state.regs.rsi,
                        found_state.regs.rdx,
                    ]
                elif arch_name in ("ARMEL", "ARMHF"):
                    regs_to_check = [
                        found_state.regs.r0,
                        found_state.regs.r1,
                        found_state.regs.r2,
                    ]
                elif arch_name == "AARCH64":
                    regs_to_check = [
                        found_state.regs.x0,
                        found_state.regs.x1,
                        found_state.regs.x2,
                    ]
                elif arch_name == "X86":
                    sp = found_state.regs.esp
                    regs_to_check = [
                        found_state.memory.load(
                            sp + 4 * i, 4, endness=found_state.arch.memory_endness
                        )
                        for i in range(3)
                    ]

                norm_sink = (sink_api or "").lower()
                args_to_inspect = []
                if norm_sink in ("strcpy", "strcat", "memcpy", "memmove"):
                    if len(regs_to_check) > 1:
                        args_to_inspect.append(regs_to_check[1])
                elif norm_sink in ("sprintf", "snprintf"):
                    if len(regs_to_check) > 1:
                        args_to_inspect.extend(regs_to_check[1:])
                else:
                    if len(regs_to_check) > 0:
                        args_to_inspect.append(regs_to_check[0])

                sink_vars: set[str] = set()
                for arg_expr in args_to_inspect:
                    sink_vars.update(arg_expr.variables)
                    try:
                        pointed_mem = found_state.memory.load(arg_expr, 64)
                        sink_vars.update(pointed_mem.variables)
                    except Exception:
                        pass

                expected_prefixes: list[str] = []
                if source_api:
                    s_low = source_api.lower()
                    expected_prefixes.append(f"taint_{s_low}")
                    expected_prefixes.append(s_low)
                    if s_low == "argv":
                        expected_prefixes.extend(["arg1", "argv"])
                    elif s_low in (
                        "read",
                        "fread",
                        "fgets",
                        "gets",
                        "stdin",
                        "scanf",
                        "getline",
                    ):
                        expected_prefixes.extend(["stdin", "file_"])
                else:
                    expected_prefixes.extend(["taint", "arg1", "stdin", "file_"])

                matching_vars = [
                    v for v in sink_vars if any(prefix in v.lower() for prefix in expected_prefixes)
                ]

                if matching_vars:
                    taint_verified = True
                    data_flow_confirmed = True
                    reachability_only = False
                    evidence["taint_variables"] = list(matching_vars)
                else:
                    taint_verified = False
                    data_flow_confirmed = False
                    reachability_only = True
                    evidence["reason"] = (
                        f"Sink {sink_api} arguments do not depend on source {source_api}. "
                        f"Variables found in sink: {list(sink_vars)}"
                    )

            concrete_input = raw_concrete_input if taint_verified else None

            return {
                "satisfiable": True,
                "reachability": "reachable",
                "reachability_only": reachability_only,
                "taint_verified": taint_verified,
                "data_flow_confirmed": data_flow_confirmed,
                "concrete_input": concrete_input,
                "reachability_concrete_input": raw_concrete_input,
                "inputs": concrete_results,
                "target_address": hex(target_addr),
                "source_address": hex(source_addr) if source_addr else None,
                "evidence": evidence,
                "error": None,
            }
        else:
            # Every path failing on its very first block means nothing was explored
            if (
                simgr.errored
                and not any(simgr.stashes.values())
                and all(record.state.addr == state.addr for record in simgr.errored)
            ):
                return _not_analyzed(
                    f"Symbolic execution could not start: {simgr.errored[0].error}",
                    target_addr,
                    source_addr,
                )

            gaps = _exploration_gaps(simgr) + list(input_limits.values())
            return {
                "satisfiable": False,
                # "unreachable" is a statement about the model below, not about every input
                "reachability": "not_found" if gaps else "unreachable",
                "exploration_complete": not gaps,
                "incomplete_reasons": gaps,
                "errored_states": len(simgr.errored),
                "note": (
                    "The target was not reached, but not every path was explored, so it may "
                    "still be reachable."
                    if gaps
                    else "No explored path reaches the target from the start state, with a "
                    "50-byte argv[1] and stdin as symbolic inputs and library calls simulated."
                ),
                "reachability_only": False,
                "taint_verified": False,
                "data_flow_confirmed": False,
                "concrete_input": None,
                "target_address": hex(target_addr),
                "source_address": hex(source_addr) if source_addr else None,
                "error": None,
            }

    except Exception as e:
        return _not_analyzed(str(e), target_addr, source_addr)


def main():
    parser = argparse.ArgumentParser(description="Angr Worker for Vulnerability Hunter")
    parser.add_argument("--binary", required=True, help="Path to the binary file")
    parser.add_argument("--start-addr", type=lambda x: int(x, 0), help="Start address (hex or int)")
    parser.add_argument(
        "--target-addr",
        type=lambda x: int(x, 0),
        required=True,
        help="Target address (hex or int)",
    )
    parser.add_argument(
        "--avoid-addrs", help="Comma-separated list of addresses to avoid (hex or int)"
    )
    parser.add_argument(
        "--source-addr", type=lambda x: int(x, 0), help="Source address (hex or int)"
    )
    parser.add_argument("--source-api", help="Source API name")
    parser.add_argument("--sink-api", help="Sink API name")
    parser.add_argument(
        "--check-taint",
        action="store_true",
        help="Verify data-flow taint from source to sink",
    )

    args = parser.parse_args()

    avoid_list = None
    if args.avoid_addrs:
        try:
            avoid_list = [int(x.strip(), 0) for x in args.avoid_addrs.split(",") if x.strip()]
        except ValueError as e:
            print(json.dumps({"satisfiable": False, "error": f"Invalid avoid-addrs format: {e}"}))
            sys.exit(1)

    result = run_symbolic_execution(
        args.binary,
        args.start_addr,
        args.target_addr,
        avoid_list,
        source_addr=args.source_addr,
        source_api=args.source_api,
        sink_api=args.sink_api,
        check_taint=args.check_taint,
    )

    # Print the result as JSON to stdout
    print(json.dumps(result))


if __name__ == "__main__":
    main()
