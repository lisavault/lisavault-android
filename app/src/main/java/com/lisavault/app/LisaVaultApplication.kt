package com.lisavault.app

import android.app.Application

class LisaVaultApplication : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
        // A friend's invite code, if Play has one for this install. Never blocks start-up.
        com.lisavault.app.vault.InviteCodeStore(this).readFromPlayOnce(this)
    }
}
