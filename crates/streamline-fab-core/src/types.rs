//! Complete Microsoft Fabric element & item-type registry matching `microsoft/fabric-cli` `v1.9.0`.
//!
//! All 51 `ItemType` variants, 4 `VirtualWorkspaceType`s, 4 `VirtualItemContainerType`s,
//! 5 `OneLakeItemType`s, and 5 `FabricJobType`s are defined here in a single data-driven source
//! so upstream releases that add new item types require only a concise entry update.

use crate::error::{ErrorCode, FabError, FabResult};
use serde::{Deserialize, Serialize};
use std::fmt;

pub const UPSTREAM_FAB_VERSION: &str = "1.9.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FabricElementType {
    Tenant,
    Workspace,
    VirtualWorkspace,
    VirtualItemContainer,
    Item,
    VirtualItem,
    VirtualWorkspaceItem,
    OneLake,
    LocalPath,
    Folder,
}

impl fmt::Display for FabricElementType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tenant => "Tenant",
            Self::Workspace => "Workspace",
            Self::VirtualWorkspace => "VirtualWorkspace",
            Self::VirtualItemContainer => "VirtualItemContainer",
            Self::Item => "Item",
            Self::VirtualItem => "VirtualItem",
            Self::VirtualWorkspaceItem => "VirtualWorkspaceItem",
            Self::OneLake => "OneLake",
            Self::LocalPath => "LocalPath",
            Self::Folder => "Folder",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WorkspaceType {
    Workspace,
    Personal,
}

impl WorkspaceType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Workspace => "Workspace",
            Self::Personal => "Personal",
        }
    }

    pub fn from_str_ci(s: &str) -> FabResult<Self> {
        match s.to_ascii_lowercase().as_str() {
            "workspace" => Ok(Self::Workspace),
            "personal" => Ok(Self::Personal),
            _ => Err(FabError::new(
                ErrorCode::InvalidWorkspaceType,
                format!("Invalid workspace type '{}'", s),
            )),
        }
    }
}

impl fmt::Display for WorkspaceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VirtualWorkspaceType {
    Capacity,
    Connection,
    Gateway,
    Domain,
}

impl VirtualWorkspaceType {
    pub const ALL: &'static [Self] = &[Self::Capacity, Self::Connection, Self::Gateway, Self::Domain];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Capacity => ".capacities",
            Self::Connection => ".connections",
            Self::Gateway => ".gateways",
            Self::Domain => ".domains",
        }
    }

    pub fn item_type(&self) -> VirtualWorkspaceItemType {
        match self {
            Self::Capacity => VirtualWorkspaceItemType::Capacity,
            Self::Connection => VirtualWorkspaceItemType::Connection,
            Self::Gateway => VirtualWorkspaceItemType::Gateway,
            Self::Domain => VirtualWorkspaceItemType::Domain,
        }
    }

    pub fn from_str_ci(s: &str) -> FabResult<Self> {
        match s.to_ascii_lowercase().as_str() {
            ".capacities" => Ok(Self::Capacity),
            ".connections" => Ok(Self::Connection),
            ".gateways" => Ok(Self::Gateway),
            ".domains" => Ok(Self::Domain),
            _ => Err(FabError::new(
                ErrorCode::InvalidWorkspaceType,
                format!("Invalid virtual workspace '{}'", s),
            )),
        }
    }
}

impl fmt::Display for VirtualWorkspaceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VirtualWorkspaceItemType {
    Capacity,
    Connection,
    Gateway,
    Domain,
}

impl VirtualWorkspaceItemType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Capacity => "Capacity",
            Self::Connection => "Connection",
            Self::Gateway => "Gateway",
            Self::Domain => "Domain",
        }
    }

    pub fn from_str_ci(s: &str) -> FabResult<Self> {
        match s.to_ascii_lowercase().as_str() {
            "capacity" => Ok(Self::Capacity),
            "connection" => Ok(Self::Connection),
            "gateway" => Ok(Self::Gateway),
            "domain" => Ok(Self::Domain),
            _ => Err(FabError::new(
                ErrorCode::InvalidItemType,
                format!("Invalid virtual workspace item type '{}'", s),
            )),
        }
    }
}

impl fmt::Display for VirtualWorkspaceItemType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VirtualItemContainerType {
    SparkPool,
    ManagedIdentity,
    ManagedPrivateEndpoint,
    ExternalDataShare,
}

impl VirtualItemContainerType {
    pub const ALL: &'static [Self] = &[
        Self::SparkPool,
        Self::ManagedIdentity,
        Self::ManagedPrivateEndpoint,
        Self::ExternalDataShare,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SparkPool => ".sparkpools",
            Self::ManagedIdentity => ".managedidentities",
            Self::ManagedPrivateEndpoint => ".managedprivateendpoints",
            Self::ExternalDataShare => ".externaldatashares",
        }
    }

    pub fn item_type(&self) -> VirtualItemType {
        match self {
            Self::SparkPool => VirtualItemType::SparkPool,
            Self::ManagedIdentity => VirtualItemType::ManagedIdentity,
            Self::ManagedPrivateEndpoint => VirtualItemType::ManagedPrivateEndpoint,
            Self::ExternalDataShare => VirtualItemType::ExternalDataShare,
        }
    }

    pub fn from_str_ci(s: &str) -> FabResult<Self> {
        match s.to_ascii_lowercase().as_str() {
            ".sparkpools" => Ok(Self::SparkPool),
            ".managedidentities" => Ok(Self::ManagedIdentity),
            ".managedprivateendpoints" => Ok(Self::ManagedPrivateEndpoint),
            ".externaldatashares" => Ok(Self::ExternalDataShare),
            _ => Err(FabError::new(
                ErrorCode::InvalidItemType,
                format!("Invalid virtual item container '{}'", s),
            )),
        }
    }
}

impl fmt::Display for VirtualItemContainerType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VirtualItemType {
    SparkPool,
    ManagedIdentity,
    ManagedPrivateEndpoint,
    ExternalDataShare,
}

impl VirtualItemType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SparkPool => "SparkPool",
            Self::ManagedIdentity => "ManagedIdentity",
            Self::ManagedPrivateEndpoint => "ManagedPrivateEndpoint",
            Self::ExternalDataShare => "ExternalDataShare",
        }
    }

    pub fn from_str_ci(s: &str) -> FabResult<Self> {
        match s.to_ascii_lowercase().as_str() {
            "sparkpool" => Ok(Self::SparkPool),
            "managedidentity" => Ok(Self::ManagedIdentity),
            "managedprivateendpoint" => Ok(Self::ManagedPrivateEndpoint),
            "externaldatashare" => Ok(Self::ExternalDataShare),
            _ => Err(FabError::new(
                ErrorCode::InvalidItemType,
                format!("Invalid virtual item type '{}'", s),
            )),
        }
    }
}

impl fmt::Display for VirtualItemType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OneLakeItemType {
    Folder,
    File,
    Table,
    Shortcut,
    Undefined,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FabricJobType {
    SparkJob,
    RunNotebook,
    Pipeline,
    TableMaintenance,
    RefreshGraph,
}

impl FabricJobType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SparkJob => "sparkjob",
            Self::RunNotebook => "RunNotebook",
            Self::Pipeline => "Pipeline",
            Self::TableMaintenance => "TableMaintenance",
            Self::RefreshGraph => "refreshGraph",
        }
    }
}

/// Complete registry of all 51 Fabric `ItemType` values in `microsoft/fabric-cli` `v1.9.0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ItemType {
    // Portal-only types
    AISkill,
    ApacheAirflowJob,
    Exploration,
    RetailDataManager,
    HealthcareDataSolution,
    MetricSet,
    SustainabilityDataSolution,

    // API types
    AnomalyDetector,
    AppBackend,
    CosmosDBDatabase,
    Dashboard,
    Datamart,
    DataBuildToolJob,
    DataPipeline,
    DigitalTwinBuilder,
    DigitalTwinBuilderFlow,
    Environment,
    Eventhouse,
    EventSchemaSet,
    Eventstream,
    GraphModel,
    KQLDashboard,
    KQLDatabase,
    KQLQueryset,
    Lakehouse,
    Map,
    MirroredWarehouse,
    MirroredDatabase,
    MLExperiment,
    MLModel,
    Notebook,
    Ontology,
    OrgApp,
    OrgAppAudience,
    PaginatedReport,
    Plan,
    Reflex,
    Report,
    SemanticModel,
    SparkJobDefinition,
    SQLEndpoint,
    Warehouse,
    CopyJob,
    GraphQLApi,
    GraphQuerySet,
    UserDataFunction,
    MountedDataFactory,
    SQLDatabase,
    Dataflow,
    VariableLibrary,
    WarehouseSnapshot,
}

#[derive(Debug, Clone, Copy)]
pub struct ItemTypeSpec {
    pub kind: ItemType,
    pub canonical: &'static str,
    pub api_uri: &'static str,
    pub portal_uri: &'static str,
    pub job_type: Option<FabricJobType>,
    pub onelake_folders: &'static [&'static str],
    pub onelake_writable_folders: &'static [&'static str],
    pub default_definition_format: Option<&'static str>,
}

pub const ALL_ITEM_SPECS: &[ItemTypeSpec] = &[
    // Portal only
    ItemTypeSpec { kind: ItemType::AISkill, canonical: "AISkill", api_uri: "aiskills", portal_uri: "aiskills", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: None },
    ItemTypeSpec { kind: ItemType::ApacheAirflowJob, canonical: "ApacheAirflowJob", api_uri: "apacheairflowprojects", portal_uri: "apacheairflowprojects", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: None },
    ItemTypeSpec { kind: ItemType::Exploration, canonical: "Exploration", api_uri: "explorations", portal_uri: "explorations", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: None },
    ItemTypeSpec { kind: ItemType::RetailDataManager, canonical: "RetailDataManager", api_uri: "retaildatamanagers", portal_uri: "retail-data-manager", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: None },
    ItemTypeSpec { kind: ItemType::HealthcareDataSolution, canonical: "Healthcaredatasolution", api_uri: "healthcaredatasolutions", portal_uri: "health-data-manager", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: None },
    ItemTypeSpec { kind: ItemType::MetricSet, canonical: "MetricSet", api_uri: "metricsets", portal_uri: "metricsets", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: None },
    ItemTypeSpec { kind: ItemType::SustainabilityDataSolution, canonical: "SustainabilityDataSolution", api_uri: "sustainabilitydatasolutions", portal_uri: "sustainability-data-manager", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: None },
    // API items
    ItemTypeSpec { kind: ItemType::AnomalyDetector, canonical: "AnomalyDetector", api_uri: "anomalyDetectors", portal_uri: "anomalydetectors", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::AppBackend, canonical: "AppBackend", api_uri: "appBackends", portal_uri: "appbackends", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::CosmosDBDatabase, canonical: "CosmosDBDatabase", api_uri: "cosmosDbDatabases", portal_uri: "cosmosdbdatabases", job_type: None, onelake_folders: &["Tables", "Files", "Code", "Audit"], onelake_writable_folders: &["Files"], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::Dashboard, canonical: "Dashboard", api_uri: "dashboards", portal_uri: "dashboards", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: None },
    ItemTypeSpec { kind: ItemType::Datamart, canonical: "Datamart", api_uri: "datamarts", portal_uri: "datamarts", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: None },
    ItemTypeSpec { kind: ItemType::DataBuildToolJob, canonical: "DataBuildToolJob", api_uri: "dataBuildToolJobs", portal_uri: "dbtitems", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::DataPipeline, canonical: "DataPipeline", api_uri: "dataPipelines", portal_uri: "pipelines", job_type: Some(FabricJobType::Pipeline), onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::DigitalTwinBuilder, canonical: "DigitalTwinBuilder", api_uri: "digitalTwinBuilders", portal_uri: "digital-twin-builder", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::DigitalTwinBuilderFlow, canonical: "DigitalTwinBuilderFlow", api_uri: "digitalTwinBuilderFlows", portal_uri: "digital-twin-builder-flow", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::Environment, canonical: "Environment", api_uri: "environments", portal_uri: "sparkenvironments", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::Eventhouse, canonical: "Eventhouse", api_uri: "eventhouses", portal_uri: "eventhouses", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::EventSchemaSet, canonical: "EventSchemaSet", api_uri: "eventSchemaSets", portal_uri: "eventsets", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::Eventstream, canonical: "Eventstream", api_uri: "eventstreams", portal_uri: "eventstreams", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::GraphModel, canonical: "GraphModel", api_uri: "graphModels", portal_uri: "graph", job_type: Some(FabricJobType::RefreshGraph), onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::KQLDashboard, canonical: "KQLDashboard", api_uri: "kqlDashboards", portal_uri: "kustodashboards", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::KQLDatabase, canonical: "KQLDatabase", api_uri: "kqlDatabases", portal_uri: "databases", job_type: None, onelake_folders: &["Tables", "Shortcut"], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::KQLQueryset, canonical: "KQLQueryset", api_uri: "kqlQuerysets", portal_uri: "queryworkbenches", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::Lakehouse, canonical: "Lakehouse", api_uri: "lakehouses", portal_uri: "lakehouses", job_type: Some(FabricJobType::TableMaintenance), onelake_folders: &["Files", "Tables", "TableMaintenance"], onelake_writable_folders: &["Files"], default_definition_format: None },
    ItemTypeSpec { kind: ItemType::Map, canonical: "Map", api_uri: "maps", portal_uri: "maps", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::MirroredWarehouse, canonical: "MirroredWarehouse", api_uri: "mirroredWarehouses", portal_uri: "mirroredwarehouses", job_type: None, onelake_folders: &["Files", "Tables"], onelake_writable_folders: &["Files"], default_definition_format: None },
    ItemTypeSpec { kind: ItemType::MirroredDatabase, canonical: "MirroredDatabase", api_uri: "mirroredDatabases", portal_uri: "mirroreddatabases", job_type: None, onelake_folders: &["Files", "Tables"], onelake_writable_folders: &["Files"], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::MLExperiment, canonical: "MLExperiment", api_uri: "mlExperiments", portal_uri: "mlexperiments", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: None },
    ItemTypeSpec { kind: ItemType::MLModel, canonical: "MLModel", api_uri: "mlModels", portal_uri: "mlmodels", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: None },
    ItemTypeSpec { kind: ItemType::Notebook, canonical: "Notebook", api_uri: "notebooks", portal_uri: "synapsenotebooks", job_type: Some(FabricJobType::RunNotebook), onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("ipynb") },
    ItemTypeSpec { kind: ItemType::Ontology, canonical: "Ontology", api_uri: "ontologies", portal_uri: "ontologies", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::OrgApp, canonical: "OrgApp", api_uri: "orgApps", portal_uri: "orgapps", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::OrgAppAudience, canonical: "OrgAppAudience", api_uri: "orgAppAudiences", portal_uri: "orgappaudiences", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::PaginatedReport, canonical: "PaginatedReport", api_uri: "paginatedReports", portal_uri: "rdlreports", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: None },
    ItemTypeSpec { kind: ItemType::Plan, canonical: "Plan", api_uri: "plans", portal_uri: "plans", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::Reflex, canonical: "Reflex", api_uri: "reflexes", portal_uri: "reflexes", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::Report, canonical: "Report", api_uri: "reports", portal_uri: "reports", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::SemanticModel, canonical: "SemanticModel", api_uri: "semanticModels", portal_uri: "datasets", job_type: None, onelake_folders: &["Tables"], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::SparkJobDefinition, canonical: "SparkJobDefinition", api_uri: "sparkJobDefinitions", portal_uri: "sparkjobdefinitions", job_type: Some(FabricJobType::SparkJob), onelake_folders: &["Libs", "Main", "Snapshots"], onelake_writable_folders: &["Libs", "Main"], default_definition_format: Some("SparkJobDefinitionV1") },
    ItemTypeSpec { kind: ItemType::SQLEndpoint, canonical: "SQLEndpoint", api_uri: "sqlEndpoints", portal_uri: "lakewarehouses", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: None },
    ItemTypeSpec { kind: ItemType::Warehouse, canonical: "Warehouse", api_uri: "warehouses", portal_uri: "datawarehouses", job_type: None, onelake_folders: &["Files", "Tables"], onelake_writable_folders: &["Files"], default_definition_format: None },
    ItemTypeSpec { kind: ItemType::CopyJob, canonical: "CopyJob", api_uri: "copyJobs", portal_uri: "copyjobs", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::GraphQLApi, canonical: "GraphQLApi", api_uri: "graphqlapis", portal_uri: "graphql", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::GraphQuerySet, canonical: "GraphQuerySet", api_uri: "GraphQuerySets", portal_uri: "graph-queryset", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::UserDataFunction, canonical: "UserDataFunction", api_uri: "userdatafunctions", portal_uri: "userdatafunctions", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::MountedDataFactory, canonical: "MountedDataFactory", api_uri: "mounteddatafactories", portal_uri: "mounteddatafactories", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::SQLDatabase, canonical: "SQLDatabase", api_uri: "sqlDatabases", portal_uri: "sqldatabases", job_type: None, onelake_folders: &["Tables", "Files", "Code"], onelake_writable_folders: &["Files"], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::Dataflow, canonical: "Dataflow", api_uri: "dataflows", portal_uri: "dataflows-gen2", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::VariableLibrary, canonical: "VariableLibrary", api_uri: "variablelibraries", portal_uri: "variable-libraries", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
    ItemTypeSpec { kind: ItemType::WarehouseSnapshot, canonical: "WarehouseSnapshot", api_uri: "warehouseSnapshots", portal_uri: "warehousesnapshots", job_type: None, onelake_folders: &[], onelake_writable_folders: &[], default_definition_format: Some("") },
];

impl ItemType {
    pub fn spec(&self) -> &'static ItemTypeSpec {
        ALL_ITEM_SPECS
            .iter()
            .find(|s| s.kind == *self)
            .expect("all ItemType variants are registered in ALL_ITEM_SPECS")
    }

    pub fn as_str(&self) -> &'static str {
        self.spec().canonical
    }

    pub fn api_uri(&self) -> &'static str {
        self.spec().api_uri
    }

    pub fn portal_uri(&self) -> &'static str {
        self.spec().portal_uri
    }

    pub fn job_type(&self) -> Option<FabricJobType> {
        self.spec().job_type
    }

    pub fn onelake_folders(&self) -> &'static [&'static str] {
        self.spec().onelake_folders
    }

    pub fn onelake_writable_folders(&self) -> &'static [&'static str] {
        self.spec().onelake_writable_folders
    }

    /// Resolve `--format` argument (matching `definition_format_mapping` in `fab_types.py`).
    pub fn resolve_definition_format(&self, requested: Option<&str>) -> Option<String> {
        let req = requested.unwrap_or("").trim();
        match self {
            Self::Notebook => match req.to_ascii_lowercase().as_str() {
                "" | "ipynb" | ".ipynb" => Some("ipynb".to_string()),
                ".py" | "fabricgitsource" => Some("fabricGitSource".to_string()),
                other => Some(other.to_string()),
            },
            Self::SparkJobDefinition => match req {
                "" | "SparkJobDefinitionV1" => Some("SparkJobDefinitionV1".to_string()),
                "SparkJobDefinitionV2" => Some("SparkJobDefinitionV2".to_string()),
                other => Some(other.to_string()),
            },
            Self::SemanticModel => match req.to_ascii_uppercase().as_str() {
                "" => None,
                "TMDL" => Some("TMDL".to_string()),
                "TMSL" => Some("TMSL".to_string()),
                _ => Some(req.to_string()),
            },
            _ => {
                if req.is_empty() {
                    self.spec()
                        .default_definition_format
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string())
                } else {
                    Some(req.to_string())
                }
            }
        }
    }

    pub fn from_str_ci(s: &str) -> FabResult<Self> {
        let low = s.to_ascii_lowercase();
        for spec in ALL_ITEM_SPECS {
            if spec.canonical.to_ascii_lowercase() == low {
                return Ok(spec.kind);
            }
        }
        Err(FabError::new(
            ErrorCode::InvalidItemType,
            format!("Invalid item type '{}'", s),
        ))
    }
}

impl fmt::Display for ItemType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_51_item_types_roundtrip_case_insensitively() {
        assert_eq!(ALL_ITEM_SPECS.len(), 51);
        for spec in ALL_ITEM_SPECS {
            let parsed = ItemType::from_str_ci(&spec.canonical.to_ascii_lowercase()).unwrap();
            assert_eq!(parsed, spec.kind);
            assert!(!spec.api_uri.is_empty());
            assert!(!spec.portal_uri.is_empty());
        }
    }

    #[test]
    fn definition_formats_match_v190_mapping() {
        assert_eq!(
            ItemType::Notebook.resolve_definition_format(Some(".py")).as_deref(),
            Some("fabricGitSource")
        );
        assert_eq!(
            ItemType::Notebook.resolve_definition_format(None).as_deref(),
            Some("ipynb")
        );
        assert_eq!(
            ItemType::SemanticModel.resolve_definition_format(Some("tmdl")).as_deref(),
            Some("TMDL")
        );
        assert_eq!(
            ItemType::SparkJobDefinition.resolve_definition_format(None).as_deref(),
            Some("SparkJobDefinitionV1")
        );
    }
}
