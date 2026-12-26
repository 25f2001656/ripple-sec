package com.example.ripple.security

/**
 * 64-packet sliding-window replay detector.
 *
 * Call [canAccept] before AEAD verification and [markSeen] only after AEAD verification succeeds.
 */
internal class ReplayWindow {
    private var highestSeen: Long = -1L
    private var bitmap: Long = 0L

    fun canAccept(counter: Long): Boolean {
        if (counter < 0L) return false
        if (highestSeen < 0L) return true
        if (counter > highestSeen) return true
        val diff = highestSeen - counter
        if (diff >= WINDOW_SIZE) return false
        return ((bitmap ushr diff.toInt()) and 1L) == 0L
    }

    fun markSeen(counter: Long) {
        require(counter >= 0L) { "Counter must be non-negative" }
        if (highestSeen < 0L) {
            highestSeen = counter
            bitmap = 1L
            return
        }
        if (counter > highestSeen) {
            val shift = counter - highestSeen
            bitmap = if (shift >= WINDOW_SIZE) {
                1L
            } else {
                (bitmap shl shift.toInt()) or 1L
            }
            highestSeen = counter
        } else {
            val diff = (highestSeen - counter).toInt()
            if (diff < WINDOW_SIZE) {
                bitmap = bitmap or (1L shl diff)
            }
        }
    }

    companion object {
        const val WINDOW_SIZE = 64L
    }
}
