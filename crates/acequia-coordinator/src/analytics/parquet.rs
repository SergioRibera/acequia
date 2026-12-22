//! Daily exports as Parquet (docs/analytics.md §7.3): the same columns as
//! the CSV file of the day, typed. `time` is a UTC timestamp in
//! milliseconds, ids and texts are UTF-8 strings (every id column followed
//! by its `_label`), metrics are 64-bit integers. One row group per file,
//! uncompressed: a day's file is small, and every reader takes it.

use std::collections::HashMap;
use std::sync::Arc;

use acequia_core::control::admin::{AnalyticsRow, Column};
use parquet::basic::{ConvertedType, Repetition, Type as Physical};
use parquet::column::writer::ColumnWriter;
use parquet::data_type::ByteArray;
use parquet::file::properties::WriterProperties;
use parquet::file::writer::SerializedFileWriter;
use parquet::schema::types::Type;

/// Why a file could not be written.
#[derive(Debug, thiserror::Error)]
#[error("parquet export: {0}")]
pub struct ParquetError(#[from] parquet::errors::ParquetError);

/// One output column: its name and how its values read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Time,
    Text,
    Count,
}

/// The day as Parquet: `columns` and `rows` as a query answered them,
/// labels of the ids in `labels`.
///
/// # Errors
///
/// [`ParquetError`] when the writer refuses the data.
pub fn write<S: std::hash::BuildHasher>(
    columns: &[Column],
    rows: &[AnalyticsRow],
    labels: &HashMap<String, String, S>,
) -> Result<Vec<u8>, ParquetError> {
    // (name, kind, source column index, whether it is the label of an id)
    let mut layout: Vec<(String, Kind, usize, bool)> = Vec::new();
    for (index, column) in columns.iter().enumerate() {
        let kind = match column.kind.as_str() {
            "timestamp" => Kind::Time,
            "count" => Kind::Count,
            _ => Kind::Text,
        };
        layout.push((column.name.clone(), kind, index, false));
        if column.kind == "id" {
            layout.push((format!("{}_label", column.name), Kind::Text, index, true));
        }
    }
    let fields = layout
        .iter()
        .map(|(name, kind, ..)| {
            let field = match kind {
                Kind::Time => Type::primitive_type_builder(name, Physical::INT64)
                    .with_repetition(Repetition::REQUIRED)
                    .with_converted_type(ConvertedType::TIMESTAMP_MILLIS),
                Kind::Count => Type::primitive_type_builder(name, Physical::INT64)
                    .with_repetition(Repetition::REQUIRED),
                Kind::Text => Type::primitive_type_builder(name, Physical::BYTE_ARRAY)
                    .with_repetition(Repetition::REQUIRED)
                    .with_converted_type(ConvertedType::UTF8),
            };
            field.build().map(Arc::new)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let schema = Arc::new(
        Type::group_type_builder("analytics")
            .with_fields(fields)
            .build()?,
    );
    let props = Arc::new(WriterProperties::builder().build());
    let mut out = Vec::new();
    let mut writer = SerializedFileWriter::new(&mut out, schema, props)?;
    let mut group = writer.next_row_group()?;
    let keys = columns
        .iter()
        .take_while(|column| column.kind != "count")
        .count();
    let mut index = 0;
    while let Some(mut column) = group.next_column()? {
        let Some((_, kind, source, label)) = layout.get(index) else {
            break;
        };
        index += 1;
        let text = |row: &AnalyticsRow| -> String {
            let value = row.keys.get(*source).cloned().unwrap_or_default();
            if *label {
                labels.get(&value).cloned().unwrap_or_default()
            } else {
                value
            }
        };
        match (kind, column.untyped()) {
            (Kind::Time, ColumnWriter::Int64ColumnWriter(writer)) => {
                let values: Vec<i64> = rows
                    .iter()
                    .map(|row| {
                        crate::api::analytics::parse_rfc3339(&text(row))
                            .map_or(0, |secs| secs.saturating_mul(1_000))
                    })
                    .collect();
                writer.write_batch(&values, None, None)?;
            }
            (Kind::Count, ColumnWriter::Int64ColumnWriter(writer)) => {
                let values: Vec<i64> = rows
                    .iter()
                    .map(|row| {
                        source
                            .checked_sub(keys)
                            .and_then(|at| row.values.get(at))
                            .copied()
                            .unwrap_or(0)
                    })
                    .collect();
                writer.write_batch(&values, None, None)?;
            }
            (Kind::Text, ColumnWriter::ByteArrayColumnWriter(writer)) => {
                let values: Vec<ByteArray> = rows
                    .iter()
                    .map(|row| ByteArray::from(text(row).into_bytes()))
                    .collect();
                writer.write_batch(&values, None, None)?;
            }
            _ => {
                return Err(ParquetError(parquet::errors::ParquetError::General(
                    "column type mismatch".to_owned(),
                )));
            }
        }
        column.close()?;
    }
    group.close()?;
    writer.close()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use parquet::file::reader::{FileReader, SerializedFileReader};
    use parquet::record::Field;

    use super::*;

    fn column(name: &str, kind: &str) -> Column {
        Column {
            name: name.to_owned(),
            kind: kind.to_owned(),
        }
    }

    #[test]
    fn a_day_round_trips() {
        let columns = vec![
            column("time", "timestamp"),
            column("group", "id"),
            column("kind", "text"),
            column("devices", "count"),
            column("people", "count"),
        ];
        let rows = vec![
            AnalyticsRow {
                keys: vec![
                    "2026-12-21T00:00:00Z".to_owned(),
                    "aa".to_owned(),
                    "os/linux".to_owned(),
                ],
                values: vec![12, 7],
            },
            AnalyticsRow {
                keys: vec![
                    "2026-12-21T00:00:00Z".to_owned(),
                    "other".to_owned(),
                    "os/ios".to_owned(),
                ],
                values: vec![3, 5],
            },
        ];
        let labels = HashMap::from([("aa".to_owned(), "Ventas".to_owned())]);
        let bytes = write(&columns, &rows, &labels).unwrap();
        let reader = SerializedFileReader::new(bytes::Bytes::from(bytes)).unwrap();
        let names: Vec<String> = reader
            .metadata()
            .file_metadata()
            .schema_descr()
            .columns()
            .iter()
            .map(|column| column.name().to_owned())
            .collect();
        assert_eq!(
            names,
            ["time", "group", "group_label", "kind", "devices", "people"]
        );
        let read: Vec<Vec<Field>> = reader
            .get_row_iter(None)
            .unwrap()
            .map(|row| {
                row.unwrap()
                    .get_column_iter()
                    .map(|(_, field)| field.clone())
                    .collect()
            })
            .collect();
        assert_eq!(read.len(), 2);
        assert_eq!(read[0][0], Field::TimestampMillis(1_797_811_200_000));
        assert_eq!(read[0][2], Field::Str("Ventas".to_owned()));
        assert_eq!(read[1][2], Field::Str(String::new()));
        assert_eq!(read[0][4], Field::Long(12));
        assert_eq!(read[1][5], Field::Long(5));
    }

    #[test]
    fn an_empty_day_has_its_columns() {
        let bytes = write(&[column("time", "timestamp")], &[], &HashMap::new()).unwrap();
        let reader = SerializedFileReader::new(bytes::Bytes::from(bytes)).unwrap();
        assert_eq!(reader.metadata().file_metadata().num_rows(), 0);
    }
}
