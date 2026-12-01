module "platform_vke" {
  source = "git::https://github.com/nestharus/managed-ai-platform-infra.git//modules/platform-vke?ref=975fcf2c5aec482e993dc23568275b0b8721b9a1"

  cluster = {
    name             = "membus-${var.environment}-vke"
    region           = var.region
    version          = var.k8s_version
    vpc_name         = "membus-${var.environment}-vpc"
    vpc_subnet       = var.vpc_v4_subnet
    vpc_prefix       = var.vpc_v4_subnet_mask
    ha_controlplanes = var.ha_controlplanes
    worker_label     = "membus-${var.environment}-workers"
    worker_plan      = var.node_pool_plan
    worker_count     = var.node_pool_count
    worker_max       = var.node_pool_max_nodes
    worker_labels = {
      "membus.oulipoly.io/environment" = var.environment
      "membus.oulipoly.io/workload"    = "membus-ab"
    }
    storage_class       = var.storage_class_name
    allowed_admin_cidrs = var.allowed_admin_cidrs
  }
}

moved {
  from = vultr_kubernetes.membus
  to   = module.platform_vke.vultr_kubernetes.cluster
}

moved {
  from = vultr_vpc.membus
  to   = module.platform_vke.module.vpc.vultr_vpc.this
}

moved {
  from = vultr_firewall_rule.admin_https
  to   = module.platform_vke.vultr_firewall_rule.admin_api
}
