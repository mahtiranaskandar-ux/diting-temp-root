# CVE-2026-99490 per-kernel profile for garnet (Redmi Note 13 Pro 5G, 2312DRA50G).
# Derived statically 2026-12-31 from the garnet 5.10.246 vmlinux.elf
# (SHA-256 0a67a2c2131bd400d7ebef0dda7e9b2aad4dd3a603b8220bbb0cef743097de6f)
# and port/garnet-5.10.246.kallsyms.txt; not executed on-device.
#
# This profile is for the independent CVE-2026-99490 Route 4 (credload) port.
# It is intentionally separate from port/garnet-5.10.246.profile.json (CVE-2026-99491).
# Do not reuse another kernel's profile values or manager LKO.
release=5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348
hid_sites=0xffffffc009122754,0xffffffc00910f274
wacom_sites=0xffffffc009169fa8
data_sites=0xffffffc00916d918,0xffffffc00916d918
uhid_hid_driver=0xffffffc00a8f1d78
uhid_hid_start=0xffffffc009122958
skb_site=0xffffffc0092d9730
hid_open_report=0xffffffc00910c010
# Safe non-zero start callback: uclogic_resume.cfi_jt (classic CFI thunk).
wacom_start=0xffffffc00982ccc8
wacom_hid_str=0xffffffc00a0b4e31
uhid_raw_request=0xffffffc009123290
selinux_state=0xffffffc00aa53b90
wacom_udev_list_lock=0xffffffc00a8f7338
cred_site_low21=0x18585c
worker_link=0xffffffc00983eaf8
wacom_driver=0xffffffc00a8f71c0
selinux_avc=0xffffffc00aa52348
avc_node_site_low21=0xc44e0
