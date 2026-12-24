package shop

class Memory(private val unsafe: sun.misc.Unsafe) {
    fun beyond(): Long {
        val address = unsafe.allocateMemory(8)
        val value = unsafe.getLong(address + 40L) // scan: KOSI-MS-UNSAFE-001
        unsafe.freeMemory(address)
        return value
    }

    fun freedTwice() {
        val address = unsafe.allocateMemory(8)
        unsafe.freeMemory(address)
        unsafe.freeMemory(address) // scan: KOSI-MS-UNSAFE-002
    }

    fun inside(): Long {
        val address = unsafe.allocateMemory(8)
        unsafe.putLong(address, 1L)
        val value = unsafe.getLong(address)
        unsafe.freeMemory(address)
        return value
    }
}
