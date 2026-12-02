#!/usr/bin/env python3
"""Plan a package operation against selected DevKit registrations."""
import argparse
import json
import math
from pathlib import Path
import sys

from title_lifecycle import command, request_payload, run_operation
from tm_targets import TargetRegistry, select_target_list


def map_package(operand, host0):
    root = Path(host0).expanduser().resolve(strict=True)
    try:
        source = Path(operand).expanduser().resolve(strict=True)
    except OSError as error:
        if getattr(error, 'winerror', None) == 123:
            raise FileNotFoundError(operand) from error
        raise
    if not root.is_dir() or not source.is_file() or not source.is_relative_to(root):
        raise ValueError(f'Expected one package file under the served host0 root {root}')
    return root, source, 'host0:/' + source.relative_to(root).as_posix()


def package_plan(registry, operation, operand, selectors, *, host0=None, quiet=False):
    plan = dict(operation=operation, selectors=list(selectors))
    if operation == 'install':
        if host0 is None:
            raise ValueError('Install requires an explicit served host0 directory')
        root, source, operand = map_package(operand, host0)
        plan.update(host0=str(root), source=str(source))
    request_payload(operation, operand)
    selected, invalid = select_target_list(TargetRegistry(registry).targets(), plan['selectors'])
    plan.update(argument=operand, quiet=quiet, targets=selected, invalid_selectors=invalid,
                success=bool(selected) and not invalid)
    return plan


def selected_sockets(plan, paths):
    expected = {row['hardware_id'] for row in plan['targets']}
    selected = {}
    for path in dict.fromkeys(path.resolve() for path in paths):
        session = json.loads(command(path, 'target-session details'))
        if not isinstance(session, dict):
            raise ValueError(f'{path} has no registered DevKit session')
        identity = session.get('hardware_id')
        if not isinstance(identity, str) or identity.lower() not in expected:
            raise ValueError(f'{path} is connected to a DevKit outside the selection')
        identity = identity.lower()
        if identity in selected:
            raise ValueError(f'More than one control socket is supplied for DevKit {identity}')
        if plan['operation'] == 'install':
            root = session.get('file_serving_root')
            if not isinstance(root, str) or Path(root).resolve(strict=True) != Path(plan['host0']):
                raise ValueError(f'{path} must serve the selected host0 root {plan["host0"]}')
        selected[identity] = path
    if missing := expected - selected.keys():
        raise ValueError('Missing a control socket for ' + ', '.join(sorted(missing)))
    return selected


def execute_plan(plan, paths, timeout):
    if not plan['success']:
        raise ValueError('Execution requires a nonempty selection with every selector matched')
    sockets = selected_sockets(plan, paths)
    requests = [(row['hardware_id'], sockets[row['hardware_id']], plan['argument'])
                for row in plan['targets']]
    return dict(plan, **execute_requests(plan['operation'], requests, timeout, quiet=plan['quiet']))


def execute_requests(operation, requests, timeout, *, quiet=False, operation_runner=None):
    outcomes = {}
    success = True
    run = run_operation if operation_runner is None else operation_runner
    for identity, path, operand in requests:
        request = 'title-operation ' + json.dumps([operation, operand])
        try:
            result = run(path, request, None, timeout, False, quiet=quiet)
        except (OSError, ValueError) as error:
            result = dict(success=False, error=str(error))
        outcomes[identity] = dict(socket=str(path), result=result)
        # The stock synchronous call returns the DCMP status. Its completion
        # callback also reports the raw tool result without changing that call.
        callback_error = (result.get('loadp_result') == 0 and result.get('dcmp_status') == 0
                          and bool(result.get('tool_result')) and not result.get('cancelled'))
        call_succeeded = result['success'] or callback_error
        success = success and call_succeeded
        if operation == 'uninstall' and (not call_succeeded or result.get('ignored_missing')):
            break
    return dict(success=success, results=outcomes,
                unattempted=[identity for identity, _, _ in requests if identity not in outcomes])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--registry', type=Path, help='DevKit registration database')
    parser.add_argument('--execute', action='store_true', help='run the plan through the supplied control sockets')
    parser.add_argument('--socket', '--control', dest='socket', action='append', default=[], type=Path, metavar='PATH',
                        help='one existing registered control socket per selected DevKit')
    parser.add_argument('--timeout', type=float, help='seconds to wait for the native result per DevKit')
    operations = parser.add_subparsers(dest='operation', required=True)
    install = operations.add_parser('install', help='select DevKits for a single local package')
    install.add_argument('--host0', required=True, type=Path, metavar='DIRECTORY', help='served package root')
    install.add_argument('operand', metavar='PACKAGE')
    uninstall = operations.add_parser('uninstall', help='select DevKits for an exact title ID')
    uninstall.add_argument('--quiet', action='store_true', help='treat an absent title as success')
    uninstall.add_argument('operand', metavar='TITLE_ID')
    for subparser in (install, uninstall):
        subparser.add_argument('selectors', nargs='*', metavar='DEVKIT',
                               help='saved name or hardware-ID patterns. Omit to select the default')
    args = parser.parse_args(argv)
    if args.execute != bool(args.socket):
        parser.error('Use --execute with one explicit --socket per selected DevKit')
    timeout = args.timeout if args.timeout is not None else 180
    if not math.isfinite(timeout) or timeout <= 0:
        parser.error('--timeout must be positive and finite')
    plan = package_plan(args.registry, args.operation, args.operand, args.selectors,
                        host0=getattr(args, 'host0', None), quiet=getattr(args, 'quiet', False))
    result = execute_plan(plan, args.socket, timeout) if args.execute else plan
    print(json.dumps(result, indent=2))
    return 0 if result['success'] else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, ValueError) as error:
        sys.exit(f'package_targets: {error}')
