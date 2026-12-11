package com.packrelay.mixin;

import com.packrelay.client.PackRelayClient;
import net.minecraft.client.network.ClientLoginNetworkHandler;
//? if >=1.21 {
/*import net.minecraft.network.DisconnectionInfo;*/
//?} else {
import net.minecraft.text.Text;
//?}
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

@Mixin(value = ClientLoginNetworkHandler.class, priority = 500)
public abstract class LoginDisconnectMixin {
    //? if >=1.21 {
    /*@Inject(method = "onDisconnected", at = @At("HEAD"), cancellable = true)
    private void packrelay$keepDeliveryScreen(DisconnectionInfo info, CallbackInfo ci) {
        // Priority 500 intercepts before default-priority (1000) AutoReconnect / custom disconnect screen mods.
        String text = (info == null || info.reason() == null) ? "" : info.reason().getString();
        if (PackRelayClient.handleDisconnect(this, text)) {
            ci.cancel();
        }
    }*/
    //?} else {
    @Inject(method = "onDisconnected", at = @At("HEAD"), cancellable = true)
    private void packrelay$keepDeliveryScreen(Text reason, CallbackInfo ci) {
        // Priority 500 intercepts before default-priority (1000) AutoReconnect / custom disconnect screen mods.
        String text = reason == null ? "" : reason.getString();
        if (PackRelayClient.handleDisconnect(this, text)) {
            ci.cancel();
        }
    }
    //?}
}
