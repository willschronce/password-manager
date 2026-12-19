
fn main() {
    let size = 256;
    let rgba = password_manager::logo::rgba(size);
    let image = image::RgbaImage::from_raw(size, size, rgba).expect("logo pixels");
    std::fs::create_dir_all("docs").expect("create docs/");
    image.save("docs/logo.png").expect("write docs/logo.png");
    println!("wrote docs/logo.png ({size}x{size})");
}
