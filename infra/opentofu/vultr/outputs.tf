output "vpc_id" {
  description = "Vultr VPC identifier isolating the cluster private network."
  value       = module.platform_vke.vpc_id
}

output "vpc_cidr" {
  description = "Allocated private IPv4 CIDR block for this environment."
  value       = module.platform_vke.vpc_cidr
}

output "cluster_id" {
  description = "Vultr Kubernetes Engine (VKE) cluster ID."
  value       = module.platform_vke.cluster_id
}

output "cluster_firewall_group_id" {
  description = "VKE-managed firewall group ID receiving approved admin CIDR rules."
  value       = module.platform_vke.cluster_firewall_group_id
}

output "cluster_endpoint" {
  description = "VKE Kubernetes API endpoint URL."
  value       = module.platform_vke.cluster_endpoint
}

output "storage_class_name" {
  description = "Recommended Vultr CSI StorageClass for Flux-managed membus-data-slot-a and membus-data-slot-b PVCs."
  value       = module.platform_vke.storage_class_name
}

output "kubeconfig_raw" {
  description = "Base64-encoded VKE kubeconfig (sensitive; write with chmod 600)."
  value       = module.platform_vke.kubeconfig_raw
  sensitive   = true
}
