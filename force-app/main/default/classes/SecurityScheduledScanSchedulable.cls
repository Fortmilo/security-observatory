public inherited sharing class SecurityScheduledScanSchedulable implements Schedulable {
    @TestVisible
    private static final Integer SCHEDULED_QUEUEABLE_MAX_STACK_DEPTH = 8;

    public void execute(SchedulableContext context) {
        System.enqueueJob(
            new SecurityScheduledScanStartQueueable(),
            buildStartQueueableAsyncOptions()
        );
    }

    @TestVisible
    private static System.AsyncOptions buildStartQueueableAsyncOptions() {
        System.AsyncOptions options = new System.AsyncOptions();
        options.MaximumQueueableStackDepth =
            SCHEDULED_QUEUEABLE_MAX_STACK_DEPTH;
        return options;
    }
}
