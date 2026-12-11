package com.packrelay.mixin;

import com.packrelay.PackRelay;
import net.minecraft.server.network.ServerLoginNetworkHandler;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

@Mixin(value = ServerLoginNetworkHandler.class, priority = 500)
public abstract class LoginTimeoutMixin {
    @Shadow
    private int loginTicks;

    @Inject(method = "tick", at = @At("HEAD"))
    private void packrelay$holdNativeTimeout(CallbackInfo ci) {
        // Priority 500 runs before default-priority (1000) login-timeout injectors without modifying constants.
        if (PackRelay.pending(this)) {
            loginTicks = 0;
        }
    }
}
