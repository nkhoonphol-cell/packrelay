package com.packrelay;

import com.mojang.brigadier.Command;
import com.packrelay.core.PackRelayConstants;
import com.packrelay.net.ServerTransferService;
import com.packrelay.net.Wire;
import net.fabricmc.api.ModInitializer;
import net.fabricmc.fabric.api.command.v2.CommandRegistrationCallback;
import net.fabricmc.fabric.api.event.lifecycle.v1.ServerLifecycleEvents;
import net.fabricmc.fabric.api.event.lifecycle.v1.ServerTickEvents;
import net.fabricmc.fabric.api.networking.v1.ServerLoginConnectionEvents;
import net.fabricmc.fabric.api.networking.v1.ServerLoginNetworking;
import net.minecraft.text.Text;
import static net.minecraft.server.command.CommandManager.literal;

/** Slim Fabric entrypoint wiring server lifecycle, login networking, and OP commands. */
public final class PackRelay implements ModInitializer {
    @Override
    public void onInitialize() {
        // Run startup publish AFTER default-phase mod initialization; stop BEFORE default-phase teardown.
        Wire.registerLate(ServerLifecycleEvents.SERVER_STARTED, ServerTransferService::onServerStarted);
        Wire.registerEarly(ServerLifecycleEvents.SERVER_STOPPING, server -> ServerTransferService.onServerStopping());
        ServerTickEvents.END_SERVER_TICK.register(ServerTransferService::onEndTick);

        // Run QUERY_START and DISCONNECT BEFORE default-phase mod-check/version-check login mods.
        Wire.registerEarly(ServerLoginConnectionEvents.QUERY_START, ServerTransferService::onQueryStart);
        Wire.registerEarly(ServerLoginConnectionEvents.DISCONNECT, (handler, server) -> ServerTransferService.onDisconnect(handler));

        ServerLoginNetworking.registerGlobalReceiver(Wire.OFFER, ServerTransferService::onOfferOrFileResponse);
        ServerLoginNetworking.registerGlobalReceiver(Wire.FILE, ServerTransferService::onOfferOrFileResponse);
        ServerLoginNetworking.registerGlobalReceiver(Wire.PULSE, ServerTransferService::onPulseResponse);

        CommandRegistrationCallback.EVENT.register((dispatcher, registry, environment) ->
                dispatcher.register(literal(PackRelayConstants.MOD_ID)
                        .requires(source -> source.hasPermissionLevel(4))
                        .then(literal("publish").executes(ctx -> {
                            String error = ServerTransferService.publish(false);
                            if (error != null) {
                                ctx.getSource().sendError(Text.literal(error));
                                return 0;
                            }
                            ctx.getSource().sendFeedback(() -> Text.literal(
                                    "PackRelay publication queued. Run /packrelay status to check the result."), false);
                            return Command.SINGLE_SUCCESS;
                        }))
                        .then(literal("status").executes(ctx -> {
                            ctx.getSource().sendFeedback(() -> Text.literal(ServerTransferService.publicationStatus()), false);
                            return Command.SINGLE_SUCCESS;
                        }))));
    }

    public static boolean pending(Object handler) {
        return ServerTransferService.pending(handler);
    }
}
