pub struct Slot<T>(*mut T);

unsafe impl<T> Send for Slot<T> {} // scan: RUSI-MS-SEND-001

pub struct Checked<T>(*mut T);

unsafe impl<T: Send> Send for Checked<T> {}
