// BloodTest macOS EndpointSecurity bridge (requires Apple ES entitlement for notarized distribution).
#import <Foundation/Foundation.h>
#import <EndpointSecurity/EndpointSecurity.h>
#include "../include/bt_driver_abi.h"

int main(void) {
    @autoreleasepool {
        es_client_t *client = NULL;
        es_new_client_result_t res = es_new_client(&client, ^(es_client_t *c, const es_message_t *msg) {
            if (msg->action_type == ES_ACTION_TYPE_AUTH && msg->event_type == ES_EVENT_TYPE_AUTH_EXEC) {
                es_respond_auth_result(c, msg, ES_AUTH_RESULT_ALLOW, false);
            }
        });
        if (res != ES_NEW_CLIENT_RESULT_SUCCESS) {
            NSLog(@"BloodTest ES client init returned %d (entitlement required)", res);
            return 2;
        }
        es_event_type_t events[] = { ES_EVENT_TYPE_AUTH_EXEC, ES_EVENT_TYPE_NOTIFY_OPEN };
        es_subscribe(client, events, 2);
        [[NSRunLoop currentRunLoop] run];
        es_delete_client(client);
    }
    return 0;
}
