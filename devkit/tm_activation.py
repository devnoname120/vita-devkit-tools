"""Serve an SDK activation file when this command owns the wired DevKit."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import time

from deci4p_host import DrfpServer, NODE_VITA_SDIO, PROTOCOL_DRFP
from deci4p_wire import encode_packet
from tm_network import (NetworkLink, activation_cp_link, activation_input, apply_staged_activation,
                        execute_power, reconnect_link, restart_after_activation, staged_activation)


def activation_request(owner, cp, root, data):
    """Serve the private host0 directory while the CP processes the request."""
    files = DrfpServer(root, None, lambda _: None)
    with closing(files), ThreadPoolExecutor(max_workers=1) as worker:
        reply = worker.submit(cp.tsmp, 4, 4, cp.unit, data=data)
        while not reply.done():
            try:
                packet = next(owner.notification_packets(.1), None)
            except (OSError, ValueError):
                # The CP can have finished reading host0 before the file
                # connection was lost. Its completion determines the result.
                break
            if packet is None:
                continue
            _, source, _, protocol, payload = packet
            if protocol == PROTOCOL_DRFP and source >= NODE_VITA_SDIO:
                files.send = lambda response: owner.sendall(encode_packet(0, source, PROTOCOL_DRFP, response))
                files.receive(payload)
        return reply.result()


def activate_managed(file, host, port, unit, cp_socket, timeout, restart_timeout, *,
                     expected_hardware_id=None, progress=lambda _: None):
    file = activation_input(file)
    cp = activation_cp_link(cp_socket, timeout)
    with staged_activation(file) as staged_file, NetworkLink(host, port, timeout) as management:
        unit = (management.choose_unit(unit) if expected_hardware_id is None
                else management.registered_unit(expected_hardware_id, unit))
        identity = management.hardware_id(unit)
        if expected_hardware_id is not None and identity != expected_hardware_id:
            raise ValueError('The registered DevKit changed before activation')
        if cp.hardware_id(cp.unit) != identity:
            raise ValueError('The selected DevKit and local CP queue must match')
        progress(0)
        startup = execute_power(management, unit, 'on', restart_timeout)
        with reconnect_link(management, identity, unit, restart_timeout) as owner:
            unit = owner.unit
            if any(row['protocol'] < 0x80000000 for row in owner.registrations()):
                raise ValueError('DevKit already has an active debug owner')
            owner.open_protocol_route(PROTOCOL_DRFP, name='DRFP', deadline=time.monotonic() + restart_timeout)
            if cp.hardware_id(cp.unit) != identity:
                raise ValueError('The local CP queue changed after DevKit startup')
            progress(50)
            root = staged_file.parent
            expiration = apply_staged_activation(staged_file, root, lambda data: activation_request(owner, cp, root, data))
        restart = restart_after_activation(management, unit, identity, restart_timeout)
    progress(100)
    return dict(hardware_id=identity, unit=unit, expiration=expiration, startup=startup, restart=restart)
