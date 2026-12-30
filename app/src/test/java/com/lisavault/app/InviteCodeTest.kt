package com.lisavault.app

import com.lisavault.app.vault.InviteCode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class InviteCodeTest {
    @Test
    fun `reads the code Play passes on, encoded or not`() {
        assertEquals("AB12CD34", InviteCode.fromInstallReferrer("ref=AB12CD34"))
        assertEquals("AB12CD34", InviteCode.fromInstallReferrer("ref%3DAB12CD34"))
        assertEquals("AB12CD34", InviteCode.fromInstallReferrer("utm_source=site&ref=ab12cd34&utm_medium=x"))
    }

    @Test
    fun `an ordinary install has no code`() {
        assertNull(InviteCode.fromInstallReferrer(null))
        assertNull(InviteCode.fromInstallReferrer(""))
        assertNull(InviteCode.fromInstallReferrer("utm_source=google-play&utm_medium=organic"))
        assertNull(InviteCode.fromInstallReferrer("ref=<script>"))
        assertNull(InviteCode.fromInstallReferrer("xref=AB12CD34"))
    }

    @Test
    fun `a typed code is tidied, and anything else is dropped not sent`() {
        assertEquals("AB12CD34", InviteCode.clean("  ab12cd34 "))
        assertNull(InviteCode.clean("AB12CD3"))
        assertNull(InviteCode.clean("AB12CD3L"))  // L is not in the alphabet
        assertNull(InviteCode.clean(""))
        assertNull(InviteCode.clean(null))
    }
}
