// Device type values accepted by PATCH /api/devices/{key}, in display order.
export const DEVICE_TYPES = [
  { value: 'phone', label: 'Phone' },
  { value: 'tablet', label: 'Tablet' },
  { value: 'laptop', label: 'Laptop' },
  { value: 'desktop', label: 'Desktop' },
  { value: 'tv', label: 'TV' },
  { value: 'console', label: 'Console' },
  { value: 'speaker', label: 'Speaker' },
  { value: 'iot', label: 'IoT' },
  { value: 'printer', label: 'Printer' },
  { value: 'router', label: 'Router' },
  { value: 'server', label: 'Server' },
  { value: 'other', label: 'Other' },
];

const LABELS = Object.fromEntries(DEVICE_TYPES.map((t) => [t.value, t.label]));

export const deviceTypeLabel = (type) => LABELS[type] ?? 'Other';
