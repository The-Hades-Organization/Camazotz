meta:
  id: textrpc
doc: 'The top-level type parses client_to_device messages. Types of the other direction (from_device_key_sensor_list, from_device_key_reboot, from_device_key_config_set, from_device_key_session_keepalive, from_device_key_device_status, from_device_key_time_sync, from_device_key_firmware_version, from_device_key_device_info, from_device_key_network_stats, from_device_key_config_get, from_device_key_log_tail, from_device_key_sensor_read) are types of this file; parse them by name. Conversation state machine (documentation only): 20 states, 38 transitions, initial state `s0`.'
seq:
  - id: message
    type:
      switch-on: probe.token
      cases:
        '"/Sensor/List"': to_device_key_sensor_list
        '"/Reboot"': to_device_key_reboot
        '"/Config/Set"': to_device_key_config_set
        '"/Session/Keepalive"': to_device_key_session_keepalive
        '"/Device/Status"': to_device_key_device_status
        '"/Time/Sync"': to_device_key_time_sync
        '"/Firmware/Version"': to_device_key_firmware_version
        '"/Device/Info"': to_device_key_device_info
        '"/Network/Stats"': to_device_key_network_stats
        '"/Config/Get"': to_device_key_config_get
        '"/Log/Tail"': to_device_key_log_tail
        '"/Sensor/Read"': to_device_key_sensor_read
instances:
  probe:
    pos: 0
    type: key_probe
types:
  to_device_key_sensor_list:
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'counter, step 1, shared across types; decimal digits in ASCII'
        type: str
        size: 6
        encoding: ASCII
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'volatile, changes per session'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x45, 0x51]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x53, 0x65, 0x6e, 0x73, 0x6f, 0x72, 0x2f, 0x4c, 0x69, 0x73, 0x74]
      - id: field_09
        contents: [0x00]
      - id: field_10
        contents: [0x30, 0x30, 0x30, 0x30, 0x32]
      - id: field_11
        contents: [0x00]
      - id: field_12
        contents: [0x7b, 0x7d]
      - id: field_13
        contents: [0x00]
      - id: field_14
        doc: 'timestamp, DateDmy'
        type: str
        size: 10
        encoding: ASCII
      - id: field_15
        contents: [0x00]
      - id: field_16
        doc: 'timestamp, TimeHms'
        type: str
        size: 8
        encoding: ASCII
      - id: field_17
        contents: [0x04]
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_key_reboot:
    doc: 'Fields kept as documentation only: field_13 (offset 54, width 1), field_14 (offset 55, width 10), field_15 (offset 65, width 1), field_16 (offset 66, width 8), field_17 (offset 74, width 1).'
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'counter, step 1, shared across types; decimal digits in ASCII'
        type: str
        size: 6
        encoding: ASCII
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'volatile, changes per session'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x45, 0x51]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x52, 0x65, 0x62, 0x6f, 0x6f, 0x74]
      - id: field_09
        contents: [0x00]
      - id: field_10
        contents: [0x30, 0x30, 0x30, 0x31, 0x31]
      - id: field_11
        contents: [0x00]
      - id: field_12
        doc: 'JSON document. Schema: $: object, $.delay: integer.'
        type: str
        size-eos: true
        encoding: UTF-8
  to_device_key_config_set:
    doc: 'Fields kept as documentation only: field_13 (offset 81, width 1), field_14 (offset 82, width 10), field_15 (offset 92, width 1), field_16 (offset 93, width 8), field_17 (offset 101, width 1).'
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'counter, step 1, shared across types; decimal digits in ASCII'
        type: str
        size: 6
        encoding: ASCII
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'volatile, changes per session'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x45, 0x51]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x43, 0x6f, 0x6e, 0x66, 0x69, 0x67, 0x2f, 0x53, 0x65, 0x74]
      - id: field_09
        contents: [0x00]
      - id: field_10
        doc: 'size: value * 1 + 22 is the length of the bytes after this field; decimal digits in ASCII'
        type: str
        size: 5
        encoding: ASCII
      - id: field_11
        contents: [0x00]
      - id: field_12
        doc: 'JSON document. Schema: $: object, $.key: string, $.value: mixed.'
        type: str
        size-eos: true
        encoding: UTF-8
  to_device_key_session_keepalive:
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'counter, step 1, shared across types; decimal digits in ASCII'
        type: str
        size: 6
        encoding: ASCII
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'volatile, changes per session'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x45, 0x51]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x53, 0x65, 0x73, 0x73, 0x69, 0x6f, 0x6e, 0x2f, 0x4b, 0x65, 0x65, 0x70, 0x61, 0x6c, 0x69, 0x76, 0x65]
      - id: field_09
        contents: [0x00]
      - id: field_10
        contents: [0x30, 0x30, 0x30, 0x30, 0x32]
      - id: field_11
        contents: [0x00]
      - id: field_12
        contents: [0x7b, 0x7d]
      - id: field_13
        contents: [0x00]
      - id: field_14
        doc: 'timestamp, DateDmy'
        type: str
        size: 10
        encoding: ASCII
      - id: field_15
        contents: [0x00]
      - id: field_16
        doc: 'timestamp, TimeHms'
        type: str
        size: 8
        encoding: ASCII
      - id: field_17
        contents: [0x04]
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_key_device_status:
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'counter, step 1, shared across types; decimal digits in ASCII'
        type: str
        size: 6
        encoding: ASCII
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'volatile, changes per session'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x45, 0x51]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x44, 0x65, 0x76, 0x69, 0x63, 0x65, 0x2f, 0x53, 0x74, 0x61, 0x74, 0x75, 0x73]
      - id: field_09
        contents: [0x00]
      - id: field_10
        contents: [0x30, 0x30, 0x30, 0x30, 0x32]
      - id: field_11
        contents: [0x00]
      - id: field_12
        contents: [0x7b, 0x7d]
      - id: field_13
        contents: [0x00]
      - id: field_14
        doc: 'timestamp, DateDmy'
        type: str
        size: 10
        encoding: ASCII
      - id: field_15
        contents: [0x00]
      - id: field_16
        doc: 'timestamp, TimeHms'
        type: str
        size: 8
        encoding: ASCII
      - id: field_17
        contents: [0x04]
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_key_time_sync:
    doc: 'Fields kept as documentation only: field_13 (offset 66, width 1), field_14 (offset 67, width 10), field_15 (offset 77, width 1), field_16 (offset 78, width 8), field_17 (offset 86, width 1).'
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'counter, step 1, shared across types; decimal digits in ASCII'
        type: str
        size: 6
        encoding: ASCII
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'volatile, changes per session'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x45, 0x51]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x54, 0x69, 0x6d, 0x65, 0x2f, 0x53, 0x79, 0x6e, 0x63]
      - id: field_09
        contents: [0x00]
      - id: field_10
        contents: [0x30, 0x30, 0x30, 0x32, 0x30]
      - id: field_11
        contents: [0x00]
      - id: field_12
        doc: 'JSON document. Schema: $: object, $.epoch: integer.'
        type: str
        size-eos: true
        encoding: UTF-8
  to_device_key_firmware_version:
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'counter, step 1, shared across types; decimal digits in ASCII'
        type: str
        size: 6
        encoding: ASCII
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'volatile, changes per session'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x45, 0x51]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x46, 0x69, 0x72, 0x6d, 0x77, 0x61, 0x72, 0x65, 0x2f, 0x56, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e]
      - id: field_09
        contents: [0x00]
      - id: field_10
        contents: [0x30, 0x30, 0x30, 0x30, 0x32]
      - id: field_11
        contents: [0x00]
      - id: field_12
        contents: [0x7b, 0x7d]
      - id: field_13
        contents: [0x00]
      - id: field_14
        doc: 'timestamp, DateDmy'
        type: str
        size: 10
        encoding: ASCII
      - id: field_15
        contents: [0x00]
      - id: field_16
        doc: 'timestamp, TimeHms'
        type: str
        size: 8
        encoding: ASCII
      - id: field_17
        contents: [0x04]
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_key_device_info:
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'counter, step 1, shared across types; decimal digits in ASCII'
        type: str
        size: 6
        encoding: ASCII
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'volatile, changes per session'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x45, 0x51]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x44, 0x65, 0x76, 0x69, 0x63, 0x65, 0x2f, 0x49, 0x6e, 0x66, 0x6f]
      - id: field_09
        contents: [0x00]
      - id: field_10
        contents: [0x30, 0x30, 0x30, 0x30, 0x32]
      - id: field_11
        contents: [0x00]
      - id: field_12
        contents: [0x7b, 0x7d]
      - id: field_13
        contents: [0x00]
      - id: field_14
        doc: 'timestamp, DateDmy'
        type: str
        size: 10
        encoding: ASCII
      - id: field_15
        contents: [0x00]
      - id: field_16
        doc: 'timestamp, TimeHms'
        type: str
        size: 8
        encoding: ASCII
      - id: field_17
        contents: [0x04]
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_key_network_stats:
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'counter, step 1, shared across types; decimal digits in ASCII'
        type: str
        size: 6
        encoding: ASCII
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'volatile, changes per session'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x45, 0x51]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x4e, 0x65, 0x74, 0x77, 0x6f, 0x72, 0x6b, 0x2f, 0x53, 0x74, 0x61, 0x74, 0x73]
      - id: field_09
        contents: [0x00]
      - id: field_10
        contents: [0x30, 0x30, 0x30, 0x30, 0x32]
      - id: field_11
        contents: [0x00]
      - id: field_12
        contents: [0x7b, 0x7d]
      - id: field_13
        contents: [0x00]
      - id: field_14
        doc: 'timestamp, DateDmy'
        type: str
        size: 10
        encoding: ASCII
      - id: field_15
        contents: [0x00]
      - id: field_16
        doc: 'timestamp, TimeHms'
        type: str
        size: 8
        encoding: ASCII
      - id: field_17
        contents: [0x04]
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_key_config_get:
    doc: 'Fields kept as documentation only: field_13 (offset 66, width 1), field_14 (offset 67, width 10), field_15 (offset 77, width 1), field_16 (offset 78, width 8), field_17 (offset 86, width 1).'
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'counter, step 1, shared across types; decimal digits in ASCII'
        type: str
        size: 6
        encoding: ASCII
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'volatile, changes per session'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x45, 0x51]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x43, 0x6f, 0x6e, 0x66, 0x69, 0x67, 0x2f, 0x47, 0x65, 0x74]
      - id: field_09
        contents: [0x00]
      - id: field_10
        doc: 'size: value * 1 + 22 is the length of the bytes after this field; decimal digits in ASCII'
        type: str
        size: 5
        encoding: ASCII
      - id: field_11
        contents: [0x00]
      - id: field_12
        doc: 'JSON document. Schema: $: object, $.key: string.'
        type: str
        size-eos: true
        encoding: UTF-8
  to_device_key_log_tail:
    doc: 'Fields kept as documentation only: field_13 (offset 56, width 1), field_14 (offset 57, width 10), field_15 (offset 67, width 1), field_16 (offset 68, width 8), field_17 (offset 76, width 1).'
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'counter, step 1, shared across types; decimal digits in ASCII'
        type: str
        size: 6
        encoding: ASCII
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'volatile, changes per session'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x45, 0x51]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x4c, 0x6f, 0x67, 0x2f, 0x54, 0x61, 0x69, 0x6c]
      - id: field_09
        contents: [0x00]
      - id: field_10
        contents: [0x30, 0x30, 0x30, 0x31, 0x31]
      - id: field_11
        contents: [0x00]
      - id: field_12
        doc: 'JSON document. Schema: $: object, $.lines: integer.'
        type: str
        size-eos: true
        encoding: UTF-8
  to_device_key_sensor_read:
    doc: 'Fields kept as documentation only: field_13 (offset 65, width 1), field_14 (offset 66, width 10), field_15 (offset 76, width 1), field_16 (offset 77, width 8), field_17 (offset 85, width 1).'
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'counter, step 1, shared across types; decimal digits in ASCII'
        type: str
        size: 6
        encoding: ASCII
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'volatile, changes per session'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x45, 0x51]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x53, 0x65, 0x6e, 0x73, 0x6f, 0x72, 0x2f, 0x52, 0x65, 0x61, 0x64]
      - id: field_09
        contents: [0x00]
      - id: field_10
        contents: [0x30, 0x30, 0x30, 0x31, 0x37]
      - id: field_11
        contents: [0x00]
      - id: field_12
        doc: 'JSON document. Schema: $: object, $.channel: string.'
        type: str
        size-eos: true
        encoding: UTF-8
  from_device_key_sensor_list:
    doc: 'Fields kept as documentation only: field_13 (offset 96, width 1), field_14 (offset 97, width 10), field_15 (offset 107, width 1), field_16 (offset 108, width 8), field_17 (offset 116, width 1).'
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'echo of the request field `field_01`'
        size: 6
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'echo of the request field `field_04`'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x53, 0x50]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x53, 0x65, 0x6e, 0x73, 0x6f, 0x72, 0x2f, 0x4c, 0x69, 0x73, 0x74]
      - id: field_09
        contents: [0x00]
      - id: field_10
        doc: 'size: value * 1 + 22 is the length of the bytes after this field; decimal digits in ASCII'
        type: str
        size: 5
        encoding: ASCII
      - id: field_11
        contents: [0x00]
      - id: field_12
        doc: 'JSON document. Schema: $: object, $.channels: array, $.channels[]: string, $.count: integer.'
        type: str
        size-eos: true
        encoding: UTF-8
  from_device_key_reboot:
    doc: 'Fields kept as documentation only: field_13 (offset 60, width 1), field_14 (offset 61, width 10), field_15 (offset 71, width 1), field_16 (offset 72, width 8), field_17 (offset 80, width 1).'
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'echo of the request field `field_01`'
        size: 6
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'echo of the request field `field_04`'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x53, 0x50]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x52, 0x65, 0x62, 0x6f, 0x6f, 0x74]
      - id: field_09
        contents: [0x00]
      - id: field_10
        doc: 'size: value * 1 + 22 is the length of the bytes after this field; decimal digits in ASCII'
        type: str
        size: 5
        encoding: ASCII
      - id: field_11
        contents: [0x00]
      - id: field_12
        doc: 'JSON document. Schema: $: object, $.accepted: bool?, $.error: string?.'
        type: str
        size-eos: true
        encoding: UTF-8
  from_device_key_config_set:
    doc: 'Fields kept as documentation only: field_13 (offset 81, width 1), field_14 (offset 82, width 10), field_15 (offset 92, width 1), field_16 (offset 93, width 8), field_17 (offset 101, width 1).'
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'echo of the request field `field_01`'
        size: 6
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'echo of the request field `field_04`'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x53, 0x50]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x43, 0x6f, 0x6e, 0x66, 0x69, 0x67, 0x2f, 0x53, 0x65, 0x74]
      - id: field_09
        contents: [0x00]
      - id: field_10
        doc: 'size: value * 1 + 22 is the length of the bytes after this field; decimal digits in ASCII'
        type: str
        size: 5
        encoding: ASCII
      - id: field_11
        contents: [0x00]
      - id: field_12
        doc: 'JSON document. Schema: $: object, $.key: string?, $.applied: bool?, $.error: string?.'
        type: str
        size-eos: true
        encoding: UTF-8
  from_device_key_session_keepalive:
    doc: 'Fields kept as documentation only: field_13 (offset 68, width 1), field_14 (offset 69, width 10), field_15 (offset 79, width 1), field_16 (offset 80, width 8), field_17 (offset 88, width 1).'
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'echo of the request field `field_01`'
        size: 6
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'echo of the request field `field_04`'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x53, 0x50]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x53, 0x65, 0x73, 0x73, 0x69, 0x6f, 0x6e, 0x2f, 0x4b, 0x65, 0x65, 0x70, 0x61, 0x6c, 0x69, 0x76, 0x65]
      - id: field_09
        contents: [0x00]
      - id: field_10
        contents: [0x30, 0x30, 0x30, 0x31, 0x34]
      - id: field_11
        contents: [0x00]
      - id: field_12
        doc: 'JSON document. Schema: $: object, $.alive: bool.'
        type: str
        size-eos: true
        encoding: UTF-8
  from_device_key_device_status:
    doc: 'Fields kept as documentation only: field_13 (offset 82, width 1), field_14 (offset 83, width 10), field_15 (offset 93, width 1), field_16 (offset 94, width 8), field_17 (offset 102, width 1).'
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'echo of the request field `field_01`'
        size: 6
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'echo of the request field `field_04`'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x53, 0x50]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x44, 0x65, 0x76, 0x69, 0x63, 0x65, 0x2f, 0x53, 0x74, 0x61, 0x74, 0x75, 0x73]
      - id: field_09
        contents: [0x00]
      - id: field_10
        doc: 'size: value * 1 + 22 is the length of the bytes after this field; decimal digits in ASCII'
        type: str
        size: 5
        encoding: ASCII
      - id: field_11
        contents: [0x00]
      - id: field_12
        doc: 'JSON document. Schema: $: object, $.uptime: integer?, $.state: string?, $.error: string?.'
        type: str
        size-eos: true
        encoding: UTF-8
  from_device_key_time_sync:
    doc: 'Fields kept as documentation only: field_13 (offset 110, width 1), field_14 (offset 111, width 10), field_15 (offset 121, width 1), field_16 (offset 122, width 8), field_17 (offset 130, width 1).'
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'echo of the request field `field_01`'
        size: 6
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'echo of the request field `field_04`'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x53, 0x50]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x54, 0x69, 0x6d, 0x65, 0x2f, 0x53, 0x79, 0x6e, 0x63]
      - id: field_09
        contents: [0x00]
      - id: field_10
        doc: 'size: value * 1 + 22 is the length of the bytes after this field; decimal digits in ASCII'
        type: str
        size: 5
        encoding: ASCII
      - id: field_11
        contents: [0x00]
      - id: field_12
        doc: 'JSON document. Schema: $: object, $.offset_ms: integer?, $.epoch: integer?, $.at: string?, $.error: string?.'
        type: str
        size-eos: true
        encoding: UTF-8
  from_device_key_firmware_version:
    doc: 'Fields kept as documentation only: field_13 (offset 84, width 1), field_14 (offset 85, width 10), field_15 (offset 95, width 1), field_16 (offset 96, width 8), field_17 (offset 104, width 1).'
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'echo of the request field `field_01`'
        size: 6
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'echo of the request field `field_04`'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x53, 0x50]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x46, 0x69, 0x72, 0x6d, 0x77, 0x61, 0x72, 0x65, 0x2f, 0x56, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e]
      - id: field_09
        contents: [0x00]
      - id: field_10
        contents: [0x30, 0x30, 0x30, 0x33, 0x31]
      - id: field_11
        contents: [0x00]
      - id: field_12
        doc: 'JSON document. Schema: $: object, $.version: string, $.build: integer.'
        type: str
        size-eos: true
        encoding: UTF-8
  from_device_key_device_info:
    doc: 'Fields kept as documentation only: field_13 (offset 103, width 1), field_14 (offset 104, width 10), field_15 (offset 114, width 1), field_16 (offset 115, width 8), field_17 (offset 123, width 1).'
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'echo of the request field `field_01`'
        size: 6
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'echo of the request field `field_04`'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x53, 0x50]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x44, 0x65, 0x76, 0x69, 0x63, 0x65, 0x2f, 0x49, 0x6e, 0x66, 0x6f]
      - id: field_09
        contents: [0x00]
      - id: field_10
        doc: 'size: value * 1 + 22 is the length of the bytes after this field; decimal digits in ASCII'
        type: str
        size: 5
        encoding: ASCII
      - id: field_11
        contents: [0x00]
      - id: field_12
        doc: 'JSON document. Schema: $: object, $.model: string?, $.serial: string?, $.hw: string?, $.error: string?.'
        type: str
        size-eos: true
        encoding: UTF-8
  from_device_key_network_stats:
    doc: 'Fields kept as documentation only: field_13 (offset 86, width 1), field_14 (offset 87, width 10), field_15 (offset 97, width 1), field_16 (offset 98, width 8), field_17 (offset 106, width 1).'
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'echo of the request field `field_01`'
        size: 6
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'echo of the request field `field_04`'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x53, 0x50]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x4e, 0x65, 0x74, 0x77, 0x6f, 0x72, 0x6b, 0x2f, 0x53, 0x74, 0x61, 0x74, 0x73]
      - id: field_09
        contents: [0x00]
      - id: field_10
        doc: 'size: value * 1 + 22 is the length of the bytes after this field; decimal digits in ASCII'
        type: str
        size: 5
        encoding: ASCII
      - id: field_11
        contents: [0x00]
      - id: field_12
        doc: 'JSON document. Schema: $: object, $.rx: integer, $.tx: integer, $.errors: integer.'
        type: str
        size-eos: true
        encoding: UTF-8
  from_device_key_config_get:
    doc: 'Fields kept as documentation only: field_13 (offset 81, width 1), field_14 (offset 82, width 10), field_15 (offset 92, width 1), field_16 (offset 93, width 8), field_17 (offset 101, width 1).'
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'echo of the request field `field_01`'
        size: 6
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'echo of the request field `field_04`'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x53, 0x50]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x43, 0x6f, 0x6e, 0x66, 0x69, 0x67, 0x2f, 0x47, 0x65, 0x74]
      - id: field_09
        contents: [0x00]
      - id: field_10
        doc: 'size: value * 1 + 22 is the length of the bytes after this field; decimal digits in ASCII'
        type: str
        size: 5
        encoding: ASCII
      - id: field_11
        contents: [0x00]
      - id: field_12
        doc: 'JSON document. Schema: $: object, $.key: string?, $.value: mixed?, $.error: string?.'
        type: str
        size-eos: true
        encoding: UTF-8
  from_device_key_log_tail:
    doc: 'Fields kept as documentation only: field_13 (offset 94, width 1), field_14 (offset 95, width 10), field_15 (offset 105, width 1), field_16 (offset 106, width 8), field_17 (offset 114, width 1).'
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'echo of the request field `field_01`'
        size: 6
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'echo of the request field `field_04`'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x53, 0x50]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x4c, 0x6f, 0x67, 0x2f, 0x54, 0x61, 0x69, 0x6c]
      - id: field_09
        contents: [0x00]
      - id: field_10
        doc: 'size: value * 1 + 22 is the length of the bytes after this field; decimal digits in ASCII'
        type: str
        size: 5
        encoding: ASCII
      - id: field_11
        contents: [0x00]
      - id: field_12
        doc: 'JSON document. Schema: $: object, $.entries: array, $.entries[]: string.'
        type: str
        size-eos: true
        encoding: UTF-8
  from_device_key_sensor_read:
    doc: 'Fields kept as documentation only: field_13 (offset 90, width 1), field_14 (offset 91, width 10), field_15 (offset 101, width 1), field_16 (offset 102, width 8), field_17 (offset 110, width 1).'
    seq:
      - id: field_00
        contents: [0x01]
      - id: field_01
        doc: 'echo of the request field `field_01`'
        size: 6
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'masked (ip)'
        size: 11
      - id: field_04
        doc: 'echo of the request field `field_04`'
        size: 5
      - id: field_05
        contents: [0x00]
      - id: field_06
        contents: [0x52, 0x53, 0x50]
      - id: field_07
        contents: [0x00]
      - id: field_08
        contents: [0x2f, 0x53, 0x65, 0x6e, 0x73, 0x6f, 0x72, 0x2f, 0x52, 0x65, 0x61, 0x64]
      - id: field_09
        contents: [0x00]
      - id: field_10
        doc: 'size: value * 1 + 22 is the length of the bytes after this field; decimal digits in ASCII'
        type: str
        size: 5
        encoding: ASCII
      - id: field_11
        contents: [0x00]
      - id: field_12
        doc: 'JSON document. Schema: $: object, $.channel: string?, $.value: number?, $.ok: bool?, $.error: string?.'
        type: str
        size-eos: true
        encoding: UTF-8
  key_probe:
    seq:
      - id: skipped
        type: str
        terminator: 0
        encoding: ASCII
        repeat: expr
        repeat-expr: 3
      - id: token
        type: str
        terminator: 0
        encoding: ASCII
