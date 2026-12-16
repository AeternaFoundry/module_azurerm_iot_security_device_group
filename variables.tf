variable "iot_security_device_groups" {
  description = <<EOT
Map of iot_security_device_groups, attributes below
Required:
    - iothub_id
    - name
Optional:
    - allow_rule (block):
        - connection_from_ips_not_allowed (optional)
        - connection_to_ips_not_allowed (optional)
        - local_users_not_allowed (optional)
        - processes_not_allowed (optional)
    - range_rule (block):
        - duration (required)
        - max (required)
        - min (required)
        - type (required)
    - timeouts (block):
        - create (optional)
        - delete (optional)
        - read (optional)
        - update (optional)
EOT

  type = map(object({
    iothub_id = string
    name      = string
    allow_rule = optional(object({
      connection_from_ips_not_allowed = optional(set(string))
      connection_to_ips_not_allowed   = optional(set(string))
      local_users_not_allowed         = optional(set(string))
      processes_not_allowed           = optional(set(string))
    }))
    range_rule = optional(list(object({
      duration = string
      max      = number
      min      = number
      type     = string
    })))
    timeouts = optional(object({
      create = optional(string)
      delete = optional(string)
      read   = optional(string)
      update = optional(string)
    }))
  }))
  validation {
    condition = alltrue([
      for k, v in var.iot_security_device_groups : (
        length(v.name) > 0
      )
    ])
    error_message = "must not be empty"
  }
  validation {
    condition = alltrue([
      for k, v in var.iot_security_device_groups : (
        v.allow_rule == null || (v.allow_rule.connection_from_ips_not_allowed == null || (alltrue([for x in v.allow_rule.connection_from_ips_not_allowed : can(regex("^([0-9]{1,3}\\.){3}[0-9]{1,3}(/([0-9]|[1-2][0-9]|3[0-2]))?$", x))])))
      )
    ])
    error_message = "must start with IPV4 address and/or slash, number of bits (0-32) as prefix. Example: 127.0.0.1/8"
  }
  validation {
    condition = alltrue([
      for k, v in var.iot_security_device_groups : (
        v.allow_rule == null || (v.allow_rule.connection_to_ips_not_allowed == null || (alltrue([for x in v.allow_rule.connection_to_ips_not_allowed : can(regex("^([0-9]{1,3}\\.){3}[0-9]{1,3}(/([0-9]|[1-2][0-9]|3[0-2]))?$", x))])))
      )
    ])
    error_message = "must start with IPV4 address and/or slash, number of bits (0-32) as prefix. Example: 127.0.0.1/8"
  }
  validation {
    condition = alltrue([
      for k, v in var.iot_security_device_groups : (
        v.range_rule == null || alltrue([for item in v.range_rule : (contains(["ActiveConnectionsNotInAllowedRange", "AmqpC2DMessagesNotInAllowedRange", "MqttC2DMessagesNotInAllowedRange", "HttpC2DMessagesNotInAllowedRange", "AmqpC2DRejectedMessagesNotInAllowedRange", "MqttC2DRejectedMessagesNotInAllowedRange", "HttpC2DRejectedMessagesNotInAllowedRange", "AmqpD2CMessagesNotInAllowedRange", "MqttD2CMessagesNotInAllowedRange", "HttpD2CMessagesNotInAllowedRange", "DirectMethodInvokesNotInAllowedRange", "FailedLocalLoginsNotInAllowedRange", "FileUploadsNotInAllowedRange", "QueuePurgesNotInAllowedRange", "TwinUpdatesNotInAllowedRange", "UnauthorizedOperationsNotInAllowedRange"], item.type))])
      )
    ])
    error_message = "must be one of: \"ActiveConnectionsNotInAllowedRange\", \"AmqpC2DMessagesNotInAllowedRange\", \"MqttC2DMessagesNotInAllowedRange\", \"HttpC2DMessagesNotInAllowedRange\", \"AmqpC2DRejectedMessagesNotInAllowedRange\", \"MqttC2DRejectedMessagesNotInAllowedRange\", \"HttpC2DRejectedMessagesNotInAllowedRange\", \"AmqpD2CMessagesNotInAllowedRange\", \"MqttD2CMessagesNotInAllowedRange\", \"HttpD2CMessagesNotInAllowedRange\", \"DirectMethodInvokesNotInAllowedRange\", \"FailedLocalLoginsNotInAllowedRange\", \"FileUploadsNotInAllowedRange\", \"QueuePurgesNotInAllowedRange\", \"TwinUpdatesNotInAllowedRange\", \"UnauthorizedOperationsNotInAllowedRange\""
  }
  validation {
    condition = alltrue([
      for k, v in var.iot_security_device_groups : (
        v.range_rule == null || alltrue([for item in v.range_rule : (item.max >= 0)])
      )
    ])
    error_message = "must be at least 0"
  }
  validation {
    condition = alltrue([
      for k, v in var.iot_security_device_groups : (
        v.range_rule == null || alltrue([for item in v.range_rule : (item.min >= 0)])
      )
    ])
    error_message = "must be at least 0"
  }
  # Note: 4 additional provider-side validators are enforced at apply time but not mirrored as validation{} blocks here (bespoke or non-mechanically-translatable).
}

