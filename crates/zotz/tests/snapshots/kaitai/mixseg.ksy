meta:
  id: mixseg
  endian: be
doc: 'The top-level type parses client_to_device messages. Types of the other direction (from_device_op_0x83, from_device_op_0x84, from_device_op_0x81, from_device_op_0x82) are types of this file; parse them by name. Conversation state machine (documentation only): 3 states, 14 transitions, initial state `s0`.'
seq:
  - id: message
    type:
      switch-on: selector & 240
      cases:
        208: to_device_op_0xd0
        160: to_device_op_0xa0
        48: to_device_op_0x30
        192: to_device_op_0xc0
        176: to_device_op_0xb0
        16: to_device_op_0x10
        144: to_device_op_0x90
        224: to_device_op_0xe0
instances:
  selector:
    pos: 5
    type: u1
types:
  to_device_op_0xd0_body:
    doc: 'The bytes measured by `field_00`.'
    seq:
      - id: field_01
        type: u1
        enum: to_device_op_0xd0_field_01
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'counter, step 1, shared across types'
        type: u1
      - id: field_04
        type: u1
        enum: to_device_op_0xd0_field_04
      - id: field_05
        type: u8
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_op_0xd0:
    doc: 'Fields kept as documentation only: field_06 (offset 33, width 3), field_07 (offset 36, width 1), field_08 (offset 37, width 3).'
    seq:
      - id: field_00
        doc: 'size: value * 1 + 0 is the length of the bytes after this field'
        type: u2
      - id: body
        type: to_device_op_0xd0_body
        size: field_00
  to_device_op_0xa0_body:
    doc: 'The bytes measured by `field_00`.'
    seq:
      - id: field_01
        type: u1
        enum: to_device_op_0xa0_field_01
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'counter, step 1, shared across types'
        type: u1
      - id: field_04
        contents: [0xa5]
      - id: field_05
        contents: [0x36, 0x8c, 0xe4]
      - id: field_06
        type: str
        size: 3
        encoding: ASCII
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_op_0xa0:
    doc: 'Fields kept as documentation only: field_07 (offset 33, width 1), field_08 (offset 34, width 2), field_09 (offset 36, width 4).'
    seq:
      - id: field_00
        doc: 'size: value * 1 + 0 is the length of the bytes after this field'
        type: u2
      - id: body
        type: to_device_op_0xa0_body
        size: field_00
  to_device_op_0x30_body:
    doc: 'The bytes measured by `field_00`.'
    seq:
      - id: field_01
        type: u1
        enum: to_device_op_0x30_field_01
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'counter, step 1, shared across types'
        type: u1
      - id: field_04
        contents: [0x3e]
      - id: field_05
        contents: [0xe9, 0xa5, 0x46]
      - id: field_06
        size: 6
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_op_0x30:
    doc: 'Fields kept as documentation only: field_07 (offset 34, width 4).'
    seq:
      - id: field_00
        doc: 'size: value * 1 + 0 is the length of the bytes after this field'
        type: u2
      - id: body
        type: to_device_op_0x30_body
        size: field_00
  to_device_op_0xc0_body:
    doc: 'The bytes measured by `field_00`.'
    seq:
      - id: field_01
        type: u1
        enum: to_device_op_0xc0_field_01
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'counter, step 1, shared across types'
        type: u1
      - id: field_04
        contents: [0xc0]
      - id: field_05
        size: 5
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_op_0xc0:
    doc: 'Fields kept as documentation only: field_06 (offset 31, width 1), field_07 (offset 32, width 1), field_08 (offset 33, width 2), field_09 (offset 35, width 4).'
    seq:
      - id: field_00
        doc: 'size: value * 1 + 0 is the length of the bytes after this field'
        type: u2
      - id: body
        type: to_device_op_0xc0_body
        size: field_00
  to_device_op_0xb0_body:
    doc: 'The bytes measured by `field_00`.'
    seq:
      - id: field_01
        type: u1
        enum: to_device_op_0xb0_field_01
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'counter, step 1, shared across types'
        type: u1
      - id: field_04
        type: u1
        enum: to_device_op_0xb0_field_04
      - id: field_05
        size: 7
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_op_0xb0:
    doc: 'Fields kept as documentation only: field_06 (offset 30, width 1), field_07 (offset 31, width 2), field_08 (offset 33, width 4).'
    seq:
      - id: field_00
        doc: 'size: value * 1 + 0 is the length of the bytes after this field'
        type: u2
      - id: body
        type: to_device_op_0xb0_body
        size: field_00
  to_device_op_0x10_body:
    doc: 'The bytes measured by `field_00`.'
    seq:
      - id: field_01
        type: u1
        enum: to_device_op_0x10_field_01
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'counter, step 1, shared across types'
        type: u1
      - id: field_04
        contents: [0x1a]
      - id: field_05
        contents: [0x7c, 0xb6, 0x89]
      - id: field_06
        type: str
        size: 3
        encoding: ASCII
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_op_0x10:
    doc: 'Fields kept as documentation only: field_07 (offset 33, width 1), field_08 (offset 34, width 2), field_09 (offset 36, width 4).'
    seq:
      - id: field_00
        doc: 'size: value * 1 + 0 is the length of the bytes after this field'
        type: u2
      - id: body
        type: to_device_op_0x10_body
        size: field_00
  to_device_op_0x90_body:
    doc: 'The bytes measured by `field_00`.'
    seq:
      - id: field_01
        type: u1
        enum: to_device_op_0x90_field_01
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'counter, step 1, shared across types'
        type: u1
      - id: field_04
        type: u1
        enum: to_device_op_0x90_field_04
      - id: field_05
        size: 6
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_op_0x90:
    doc: 'Fields kept as documentation only: field_06 (offset 31, width 1), field_07 (offset 32, width 2), field_08 (offset 34, width 4).'
    seq:
      - id: field_00
        doc: 'size: value * 1 + 0 is the length of the bytes after this field'
        type: u2
      - id: body
        type: to_device_op_0x90_body
        size: field_00
  to_device_op_0xe0_body:
    doc: 'The bytes measured by `field_00`.'
    seq:
      - id: field_01
        type: u1
        enum: to_device_op_0xe0_field_01
      - id: field_02
        contents: [0x00]
      - id: field_03
        doc: 'counter, step 1, shared across types'
        type: u1
      - id: field_04
        contents: [0xee]
      - id: field_05
        contents: [0xb6, 0x0a, 0x34]
      - id: field_06
        type: str
        size: 2
        encoding: ASCII
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  to_device_op_0xe0:
    doc: 'Fields kept as documentation only: field_07 (offset 29, width 1), field_08 (offset 30, width 1), field_09 (offset 31, width 2), field_10 (offset 33, width 4).'
    seq:
      - id: field_00
        doc: 'size: value * 1 + 0 is the length of the bytes after this field'
        type: u2
      - id: body
        type: to_device_op_0xe0_body
        size: field_00
  from_device_op_0x83_body:
    doc: 'The bytes measured by `field_00`.'
    seq:
      - id: field_01
        contents: [0x83]
      - id: field_02
        size: 6
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  from_device_op_0x83:
    doc: 'Fields kept as documentation only: field_03 (offset 30, width 3), field_04 (offset 33, width 2), field_05 (offset 35, width 2), field_06 (offset 37, width 2), field_07 (offset 39, width 2), field_08 (offset 41, width 2).'
    seq:
      - id: field_00
        doc: 'size: value * 1 + 0 is the length of the bytes after this field'
        type: u2
      - id: body
        type: from_device_op_0x83_body
        size: field_00
  from_device_op_0x84_body:
    doc: 'The bytes measured by `field_00`.'
    seq:
      - id: field_01
        contents: [0x84]
      - id: field_02
        size: 7
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  from_device_op_0x84:
    doc: 'Fields kept as documentation only: field_03 (offset 13, width 6), field_04 (offset 19, width 1), field_05 (offset 21, width 4), field_06 (offset 25, width 2), field_07 (offset 27, width 1), field_08 (offset 29, width 2), field_09 (offset 31, width 2), field_10 (offset 33, width 2), field_11 (offset 35, width 2), field_12 (offset 37, width 2), field_13 (offset 39, width 2), field_14 (offset 41, width 2), field_15 (offset 43, width 2), field_16 (offset 45, width 2), field_17 (offset 47, width 2), field_18 (offset 49, width 2), field_19 (offset 51, width 2), field_20 (offset 53, width 2), field_21 (offset 55, width 2), field_22 (offset 57, width 2), field_23 (offset 59, width 2), field_24 (offset 61, width 2), field_25 (offset 63, width 2), field_26 (offset 65, width 2), field_27 (offset 67, width 2), field_28 (offset 69, width 2), field_29 (offset 71, width 2), field_30 (offset 73, width 2), field_31 (offset 75, width 2), field_32 (offset 77, width 2), field_33 (offset 79, width 2), field_34 (offset 81, width 2), field_35 (offset 83, width 2), field_36 (offset 85, width 2), field_37 (offset 87, width 2), field_38 (offset 89, width 2), field_39 (offset 91, width 2), field_40 (offset 93, width 2), field_41 (offset 95, width 2), field_42 (offset 97, width 2), field_43 (offset 99, width 2), field_44 (offset 101, width 2), field_45 (offset 103, width 2), field_46 (offset 105, width 2), field_47 (offset 107, width 2), field_48 (offset 109, width 2), field_49 (offset 111, width 2), field_50 (offset 113, width 2), field_51 (offset 115, width 2), field_52 (offset 117, width 2), field_53 (offset 119, width 2), field_54 (offset 121, width 2), field_55 (offset 123, width 2), field_56 (offset 125, width 2), field_57 (offset 127, width 2), field_58 (offset 129, width 2), field_59 (offset 131, width 2), field_60 (offset 133, width 2), field_61 (offset 135, width 2), field_62 (offset 137, width 2), field_63 (offset 139, width 2), field_64 (offset 141, width 2), field_65 (offset 143, width 2), field_66 (offset 145, width 2), field_67 (offset 147, width 2), field_68 (offset 149, width 2), field_69 (offset 151, width 2), field_70 (offset 153, width 2), field_71 (offset 155, width 2), field_72 (offset 157, width 2), field_73 (offset 159, width 2), field_74 (offset 161, width 2), field_75 (offset 163, width 2), field_76 (offset 165, width 2), field_77 (offset 167, width 2), field_78 (offset 169, width 2), field_79 (offset 171, width 2), field_80 (offset 173, width 2), field_81 (offset 175, width 2), field_82 (offset 177, width 2), field_83 (offset 179, width 2), field_84 (offset 181, width 2), field_85 (offset 183, width 2), field_86 (offset 185, width 2), field_87 (offset 187, width 2), field_88 (offset 189, width 2), field_89 (offset 191, width 2), field_90 (offset 193, width 2), field_91 (offset 195, width 2), field_92 (offset 197, width 2), field_93 (offset 199, width 2), field_94 (offset 201, width 2), field_95 (offset 203, width 2), field_96 (offset 205, width 2), field_97 (offset 207, width 2), field_98 (offset 209, width 2), field_99 (offset 211, width 2), field_100 (offset 213, width 2), field_101 (offset 215, width 2), field_102 (offset 217, width 2), field_103 (offset 219, width 2), field_104 (offset 221, width 2), field_105 (offset 223, width 2), field_106 (offset 225, width 2), field_107 (offset 227, width 2), field_108 (offset 229, width 2), field_109 (offset 231, width 2), field_110 (offset 233, width 2), field_111 (offset 235, width 2), field_112 (offset 237, width 2), field_113 (offset 239, width 2), field_114 (offset 241, width 2), field_115 (offset 243, width 2), field_116 (offset 245, width 2), field_117 (offset 247, width 1), field_118 (offset 248, width 2), field_119 (offset 250, width 1), field_120 (offset 251, width 3).'
    seq:
      - id: field_00
        doc: 'size: value * 1 + 0 is the length of the bytes after this field'
        type: u2
      - id: body
        type: from_device_op_0x84_body
        size: field_00
  from_device_op_0x81_body:
    doc: 'The bytes measured by `field_00`.'
    seq:
      - id: field_01
        contents: [0x81]
      - id: field_02
        contents: [0x00]
      - id: field_03
        size: 5
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  from_device_op_0x81:
    doc: 'Fields kept as documentation only: field_04 (offset 30, width 3), field_05 (offset 33, width 2), field_06 (offset 35, width 2), field_07 (offset 37, width 2), field_08 (offset 39, width 2), field_09 (offset 41, width 2).'
    seq:
      - id: field_00
        doc: 'size: value * 1 + 0 is the length of the bytes after this field'
        type: u2
      - id: body
        type: from_device_op_0x81_body
        size: field_00
  from_device_op_0x82_body:
    doc: 'The bytes measured by `field_00`.'
    seq:
      - id: field_01
        contents: [0x82]
      - id: field_02
        contents: [0x00]
      - id: field_03
        size: 5
      - id: rest
        doc: 'The rest of the message.'
        size-eos: true
  from_device_op_0x82:
    doc: 'Fields kept as documentation only: field_04 (offset 30, width 3), field_05 (offset 33, width 2), field_06 (offset 35, width 2), field_07 (offset 37, width 2), field_08 (offset 39, width 2), field_09 (offset 41, width 2).'
    seq:
      - id: field_00
        doc: 'size: value * 1 + 0 is the length of the bytes after this field'
        type: u2
      - id: body
        type: from_device_op_0x82_body
        size: field_00
enums:
  to_device_op_0xd0_field_01:
    1: v_1
    2: v_2
    3: v_3
    4: v_4
  to_device_op_0xd0_field_04:
    213: v_213
    214: v_214
  to_device_op_0xa0_field_01:
    1: v_1
    2: v_2
    3: v_3
    4: v_4
  to_device_op_0x30_field_01:
    1: v_1
    2: v_2
    3: v_3
    4: v_4
  to_device_op_0xc0_field_01:
    1: v_1
    2: v_2
    3: v_3
    4: v_4
  to_device_op_0xb0_field_01:
    1: v_1
    2: v_2
    3: v_3
    4: v_4
  to_device_op_0xb0_field_04:
    181: v_181
    189: v_189
  to_device_op_0x10_field_01:
    1: v_1
    2: v_2
    3: v_3
    4: v_4
  to_device_op_0x90_field_01:
    1: v_1
    2: v_2
    3: v_3
    4: v_4
  to_device_op_0x90_field_04:
    145: v_145
    159: v_159
  to_device_op_0xe0_field_01:
    1: v_1
    2: v_2
    3: v_3
