//! Prints what a database answers.

use std::error::Error;

use tokio_postgres::{Config, NoTls};

fn main() -> Result<(), Box<dyn Error>> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?
        .block_on(run())
}

async fn run() -> Result<(), Box<dyn Error>> {
    let (client, connection) = Config::new()
        .host("127.0.0.1")
        .port(5432)
        .user("postgres")
        .password("artificial/50%@#")
        .connect(NoTls)
        .await?;
    let connection = tokio::spawn(connection);

    let zone: String = client.query_one("SHOW TimeZone", &[]).await?.try_get(0)?;
    let version: String = client
        .query_one("SHOW server_version", &[])
        .await?
        .try_get(0)?;
    println!("zone: {zone} version: {version}");
    if let Err(error) = client.execute("INSERT INTO probe VALUES (1)", &[]).await
        && let Some(code) = error.code()
    {
        println!("without the table: {}", code.code());
    }
    client
        .batch_execute(
            "CREATE TEMPORARY TABLE probe (at timestamp with time zone, title text, count integer)",
        )
        .await?;
    client
        .execute(
            "INSERT INTO probe VALUES ($1::text::timestamptz, $2, $3::text::integer)",
            &[&"2026-12-26T01:02:03.004Z", &"a\"b\\c", &"7"],
        )
        .await?;
    let row = client
        .query_one(
            "SELECT at::text, title, count FROM probe WHERE count = $1::text::integer",
            &[&"7"],
        )
        .await?;
    let (at, title, count): (String, String, i32) =
        (row.try_get(0)?, row.try_get(1)?, row.try_get(2)?);
    println!("row: {at} {title} {count}");
    drop(client);
    connection.await??;
    Ok(())
}
