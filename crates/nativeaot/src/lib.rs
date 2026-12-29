pub mod binary;
pub mod catalogue;
pub mod ctypes;
pub mod dispatch_cells;
pub mod dummy_dll;
pub mod engine;
pub mod frozen;
mod labels;
pub mod method_table;
pub mod native_format;
pub mod rehydrate;
pub mod rtr;
pub mod simd;
pub mod stacktrace;

pub use engine::{NativeAotManager, NativeAotSession};

#[cfg(test)]
mod tests;
