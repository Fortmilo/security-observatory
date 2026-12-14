public inherited sharing class SecurityScheduledScanStartQueueable implements Queueable, Database.AllowsCallouts {
    public void execute(QueueableContext context) {
        SecurityScheduledScanService.runScheduledScan();
    }
}
